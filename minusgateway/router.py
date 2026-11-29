"""OpenAI-compatible request router with shielded streaming, WHATWG SSE parsing, and secret scrubbing."""

from __future__ import annotations

import codecs
import datetime
import inspect
import json
import time
import uuid
from collections import OrderedDict
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable, Iterable, Mapping
from typing import Any

import anyio
import asyncio
import httpx
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, StreamingResponse
from starlette.background import BackgroundTask
from starlette.requests import ClientDisconnect
from starlette.types import Receive, Scope, Send

from minusgateway.catalog import ModelCatalog, filter_targets_for_acl
from minusgateway.events import GatewayEventBus, GatewayMetrics
from minusgateway.models import GatewayConfig, ProviderSpec
from minusgateway.providers.registry import ProviderRegistry
from minusgateway.quota_ledger import (
    DEFAULT_LEASE_TTL_SECONDS,
    CandidateLease,
    QuotaLedger,
    estimate_request_tokens,
    parse_retry_after,
)
from minusgateway.security import ClientPrincipal, scrub_secrets
from minusgateway.telemetry import TelemetryRecorder

RETRYABLE_STATUS_CODES = {401, 403, 408, 429, 500, 502, 503, 504, 529}
MAX_SSE_LINE_BYTES = 1024 * 1024
STREAM_KEEPALIVE_INTERVAL_SECONDS = 15.0
STREAM_LEASE_HEARTBEAT_INTERVAL_SECONDS = 45.0
STREAM_OPTIONS_CACHE_MAXLEN = 2048
STREAM_OPTIONS_CACHE_TTL_SECONDS = 3600.0
MAX_CAPTURED_OUTPUT_CHARS = 4000

_STREAM_OPTIONS_ERROR_MARKERS = (
    "stream_options",
    "include_usage",
    "extra_forbidden",
    "unknown field",
)
_MEANINGFUL_DELTA_FIELDS = ("content", "reasoning_content", "reasoning")
_UNSET = object()
_HEAVY_PAYLOAD_CHARS_THRESHOLD = 8192
_HEAVY_PAYLOAD_ITEMS_THRESHOLD = 16
_MEDIA_BLOCK_KEYS = frozenset(
    {
        "image_url",
        "input_image",
        "image",
        "input_audio",
        "file_data",
        "document",
        "input_file",
        "inlineData",
        "inline_data",
    }
)
_MEDIA_BLOCK_TYPES = frozenset(
    {"image_url", "input_image", "image", "input_audio", "document", "input_file", "file"}
)


def _obj_is_heavy_for_estimation(obj: Any, *, depth: int = 0) -> bool:
    if depth > 4:
        return True
    if isinstance(obj, str):
        return (
            len(obj) > _HEAVY_PAYLOAD_CHARS_THRESHOLD
            or obj.startswith("data:")
            or "data:" in obj[:64]
        )
    if isinstance(obj, (list, tuple)):
        if len(obj) > _HEAVY_PAYLOAD_ITEMS_THRESHOLD:
            return True
        return any(_obj_is_heavy_for_estimation(item, depth=depth + 1) for item in obj)
    if isinstance(obj, dict):
        if any(key in _MEDIA_BLOCK_KEYS for key in obj):
            return True
        block_type = obj.get("type")
        if isinstance(block_type, str) and block_type.lower() in _MEDIA_BLOCK_TYPES:
            return True
        if ("mimeType" in obj or "mime_type" in obj) and "data" in obj:
            return True
        if len(obj) > _HEAVY_PAYLOAD_ITEMS_THRESHOLD:
            return True
        return any(_obj_is_heavy_for_estimation(val, depth=depth + 1) for val in obj.values())
    return False


def _is_heavy_token_estimation_payload(payload: dict[str, Any]) -> bool:
    """Cheap structural check deciding whether token estimation should offload to a worker thread."""
    tools = payload.get("tools")
    if isinstance(tools, (list, tuple)) and len(tools) > 4:
        return True
    for key in ("system", "instructions", "systemInstruction", "messages", "input", "contents", "tools"):
        val = payload.get(key)
        if val is not None and _obj_is_heavy_for_estimation(val):
            return True
    return False


class _SSELineTooLongError(ValueError):
    """Internal signal raised when an upstream SSE line exceeds MAX_SSE_LINE_BYTES."""


def _safe_nonneg_int(val: Any) -> int:
    """Safely convert a scalar to a non-negative int, returning 0 for None, bool, or malformed values."""
    if val is None or isinstance(val, bool):
        return 0
    try:
        result = int(val)
        return result if result >= 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _usage_containers(body: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Locate (usage_dict, gemini_usage_metadata) across top-level, Anthropic message, and Responses wrappers."""
    usage = body.get("usage")
    if isinstance(usage, dict):
        usage_dict: dict[str, Any] | None = usage
    elif usage is None:
        usage_dict = None
        for wrapper_key in ("message", "response"):
            wrapper = body.get(wrapper_key)
            if isinstance(wrapper, dict) and isinstance(wrapper.get("usage"), dict):
                usage_dict = wrapper["usage"]
                break
    else:
        usage_dict = None

    um = body.get("usageMetadata")
    if isinstance(um, dict):
        um_dict: dict[str, Any] | None = um
    elif um is None and isinstance(body.get("response"), dict) and isinstance(body["response"].get("usageMetadata"), dict):
        um_dict = body["response"]["usageMetadata"]
    else:
        um_dict = None
    return usage_dict, um_dict


def _extract_usage_tokens(body: dict[str, Any]) -> tuple[int, int, int]:
    """Extract normalized (prompt_tokens, completion_tokens, total_tokens) across OpenAI, Anthropic, Responses, and Gemini."""
    usage, um = _usage_containers(body)
    if usage is not None:
        if usage.get("prompt_tokens") is not None:
            prompt = _safe_nonneg_int(usage.get("prompt_tokens"))
        else:
            # Anthropic input_tokens excludes cache_read/cache_creation; OpenAI Responses omits those two keys.
            uncached_input = _safe_nonneg_int(usage.get("input_tokens"))
            cache_read = _safe_nonneg_int(usage.get("cache_read_input_tokens"))
            cache_creation = _safe_nonneg_int(usage.get("cache_creation_input_tokens"))
            prompt = uncached_input + cache_read + cache_creation
        comp_raw = usage.get("completion_tokens") if usage.get("completion_tokens") is not None else usage.get("output_tokens")
        completion = _safe_nonneg_int(comp_raw)
        total = _safe_nonneg_int(usage.get("total_tokens")) or (prompt + completion)
        return prompt, completion, total

    if um is not None:
        prompt = _safe_nonneg_int(um.get("promptTokenCount"))
        completion = _safe_nonneg_int(um.get("candidatesTokenCount"))
        thoughts = _safe_nonneg_int(um.get("thoughtsTokenCount"))
        total = _safe_nonneg_int(um.get("totalTokenCount")) or (prompt + completion + thoughts)
        return prompt, completion, total

    return 0, 0, 0


def _extract_usage_details(body: dict[str, Any]) -> tuple[int, int, int]:
    """Return (cached_tokens, cache_creation_tokens, reasoning_tokens) across OpenAI, Anthropic, Responses, and Gemini."""
    usage, um = _usage_containers(body)
    if usage is not None:
        prompt_details = usage.get("prompt_tokens_details")
        input_details = usage.get("input_tokens_details")
        if isinstance(prompt_details, dict):
            cached_raw = prompt_details.get("cached_tokens")
        elif isinstance(input_details, dict):
            cached_raw = input_details.get("cached_tokens")
        else:
            cached_raw = usage.get("cache_read_input_tokens")
        cached = _safe_nonneg_int(cached_raw)

        creation = _safe_nonneg_int(usage.get("cache_creation_input_tokens"))

        comp_details = usage.get("completion_tokens_details")
        output_details = usage.get("output_tokens_details")
        if isinstance(comp_details, dict):
            reasoning_raw = comp_details.get("reasoning_tokens")
        elif isinstance(output_details, dict):
            reasoning_raw = output_details.get("reasoning_tokens")
        else:
            reasoning_raw = None
        reasoning = _safe_nonneg_int(reasoning_raw)
        return cached, creation, reasoning

    if um is not None:
        return (
            _safe_nonneg_int(um.get("cachedContentTokenCount")),
            0,
            _safe_nonneg_int(um.get("thoughtsTokenCount")),
        )

    return 0, 0, 0


def _is_stream_options_rejection(status_code: int, error_text: str) -> bool:
    if status_code not in (400, 422):
        return False
    lower = error_text.lower()
    return any(marker in lower for marker in _STREAM_OPTIONS_ERROR_MARKERS)


def _has_meaningful_delta(delta: dict[str, Any]) -> bool:
    for field_name in _MEANINGFUL_DELTA_FIELDS:
        val = delta.get(field_name)
        if isinstance(val, str) and val != "":
            return True
    tool_calls = delta.get("tool_calls")
    return isinstance(tool_calls, list) and len(tool_calls) > 0


def _collect_known_secrets(config: GatewayConfig) -> tuple[str, ...]:
    secrets_list: list[str] = [acc.api_key for acc in config.accounts if acc.api_key]
    secrets_list.extend(k for k in config.client_keys if k)
    secrets_list.extend(k for k in config.admin_keys if k)
    if config.langfuse.public_key:
        secrets_list.append(config.langfuse.public_key)
    if config.langfuse.secret_key:
        secrets_list.append(config.langfuse.secret_key)
    return tuple(dict.fromkeys(secrets_list))


def _request_id_from(request: Request | None) -> str:
    if request is not None:
        state_id = getattr(request.state, "request_id", None)
        if isinstance(state_id, str) and state_id.strip():
            return state_id.strip()[:64]
        header_id = request.headers.get("x-request-id")
        if header_id and header_id.strip():
            return header_id.strip()[:64]
    return uuid.uuid4().hex[:16]


async def _invoke_on_close(
    callback: Callable[..., Any],
    disconnected: bool,
) -> None:
    sig = inspect.signature(callback)
    accepts_arg = any(
        param.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.VAR_POSITIONAL)
        for param in sig.parameters.values()
    )
    result = callback(disconnected) if accepts_arg else callback()
    if inspect.isawaitable(result):
        await result


class SafeStreamingResponse(StreamingResponse):
    """StreamingResponse guaranteeing shielded cleanup on all ASGI client disconnect paths."""

    def __init__(
        self,
        content: AsyncIterable[bytes | str] | Iterable[bytes | str],
        *,
        on_close: Callable[..., Awaitable[None] | None] | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
        background: BackgroundTask | None = None,
    ) -> None:
        super().__init__(
            content=content,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
            background=background,
        )
        self._on_close = on_close
        self._closed = False
        self._disconnected = False
        self._stream_completed_cleanly = False

    async def listen_for_disconnect(self, receive: Receive) -> None:
        await super().listen_for_disconnect(receive)
        self._disconnected = True

    async def stream_response(self, send: Send) -> None:
        try:
            await super().stream_response(send)
            self._stream_completed_cleanly = True
        except (ClientDisconnect, OSError):
            self._disconnected = True
            raise

    async def _finalize(self) -> None:
        if self._closed:
            return
        self._closed = True
        aclose = getattr(self.body_iterator, "aclose", None)
        if aclose is not None:
            try:
                await aclose()
            except Exception:
                pass
        if self._on_close is not None:
            try:
                await _invoke_on_close(self._on_close, self._disconnected)
            except Exception:
                pass

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        except BaseException:
            if not self._stream_completed_cleanly:
                self._disconnected = True
            raise
        finally:
            if not self._stream_completed_cleanly:
                self._disconnected = True
            with anyio.CancelScope(shield=True):
                await self._finalize()


class _SSEState:
    """Tracks WHATWG SSE line scanning, UTF-8 decoding, usage tokens, TTFT, and errors."""

    def __init__(self, *, t_start: float) -> None:
        self.t_start = t_start
        self.decoder = codecs.getincrementaldecoder("utf-8-sig")("replace")
        self.byte_buf = bytearray()
        self.current_event_type = ""
        self.current_data_lines: list[str] = []
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.cached_tokens = 0
        self.cache_creation_tokens = 0
        self.reasoning_tokens = 0
        self.ttft_ms: float | None = None
        self.ttft_wall: datetime.datetime | None = None
        self.output_chunks: list[str] = []
        self._captured_output_chars = 0
        self.output_chars = 0
        self.stream_error: str | None = None
        self.stream_error_status = 502
        self.saw_done = False

    def feed_chunk(self, chunk: bytes) -> None:
        """Append incoming bytes, enforce 1 MiB line cap, and process complete lines."""
        self.byte_buf.extend(chunk)
        self._drain_complete_lines(eof=False)

    def finish_eof(self) -> None:
        """Flush any trailing bytes without a final newline and dispatch pending event."""
        self._drain_complete_lines(eof=True)
        if self.byte_buf:
            line = self.decoder.decode(bytes(self.byte_buf), final=True)
            self.byte_buf.clear()
            self._handle_line(line)
        else:
            tail = self.decoder.decode(b"", final=True)
            if tail:
                self._handle_line(tail)
        self._flush_pending_event()

    def _drain_complete_lines(self, *, eof: bool) -> None:
        pos = 0
        buf = self.byte_buf
        buf_len = len(buf)
        while pos < buf_len:
            cr_idx = buf.find(b"\r", pos)
            lf_idx = buf.find(b"\n", pos)
            if cr_idx == -1 and lf_idx == -1:
                break
            if lf_idx != -1 and (cr_idx == -1 or lf_idx < cr_idx):
                line_end = lf_idx
                next_pos = lf_idx + 1
            else:
                if cr_idx == buf_len - 1 and not eof:
                    break
                line_end = cr_idx
                next_pos = cr_idx + 2 if (cr_idx + 1 < buf_len and buf[cr_idx + 1] == 0x0A) else cr_idx + 1

            if (line_end - pos) > MAX_SSE_LINE_BYTES:
                raise _SSELineTooLongError("Upstream SSE line exceeded 1 MiB limit")

            raw_line = bytes(buf[pos:line_end])
            pos = next_pos
            decoded = self.decoder.decode(raw_line, final=False)
            self._handle_line(decoded)

        if pos > 0:
            del buf[:pos]
        if len(buf) > MAX_SSE_LINE_BYTES:
            raise _SSELineTooLongError("Upstream SSE line exceeded 1 MiB limit")

    def _handle_line(self, line: str) -> None:
        if line == "":
            self._flush_pending_event()
            return
        if line.startswith(":"):
            return

        if ":" in line:
            field_name, raw_val = line.split(":", 1)
            value = raw_val[1:] if raw_val.startswith(" ") else raw_val
        else:
            field_name, value = line, ""

        if field_name == "event":
            self.current_event_type = value.strip().lower()
            return

        if field_name != "data":
            return

        stripped = value.strip()
        if stripped == "[DONE]":
            self._flush_pending_event()
            self.saw_done = True
            self.current_event_type = ""
            return

        if self.current_data_lines:
            is_complete, raw_data, parsed_json = self._try_parse_buffered_data()
            if is_complete:
                self._flush_pending_event(raw_data=raw_data, preparsed_json=parsed_json)
        self.current_data_lines.append(value)

    def _try_parse_buffered_data(self) -> tuple[bool, str, Any]:
        if len(self.current_data_lines) == 1:
            raw_data = self.current_data_lines[0].strip()
        else:
            raw_data = "\n".join(self.current_data_lines).strip()
        if not raw_data:
            return False, raw_data, _UNSET
        if (raw_data[0] == "{" and raw_data[-1] != "}") or (raw_data[0] == "[" and raw_data[-1] != "]"):
            return False, raw_data, _UNSET
        try:
            return True, raw_data, json.loads(raw_data)
        except json.JSONDecodeError:
            return False, raw_data, _UNSET

    def _buffered_data_is_complete_json(self) -> bool:
        return self._try_parse_buffered_data()[0]

    def _flush_pending_event(
        self,
        *,
        raw_data: str | None = None,
        preparsed_json: Any = _UNSET,
    ) -> None:
        if not self.current_data_lines and self.current_event_type != "error":
            self.current_event_type = ""
            return

        event_type = self.current_event_type
        if raw_data is not None:
            data_str = raw_data
        elif len(self.current_data_lines) == 1:
            data_str = self.current_data_lines[0].strip()
        else:
            data_str = "\n".join(self.current_data_lines).strip()
        self.current_event_type = ""
        self.current_data_lines.clear()

        if event_type == "error":
            self.stream_error = (
                self._extract_error_message(data_str, preparsed_json=preparsed_json)
                or "upstream sse event: error"
            )
            return

        if not data_str or data_str == "[DONE]":
            if data_str == "[DONE]":
                self.saw_done = True
            return

        if preparsed_json is _UNSET:
            try:
                event = json.loads(data_str)
            except json.JSONDecodeError:
                return
        else:
            event = preparsed_json
        if not isinstance(event, dict):
            return

        if event.get("error") is not None:
            err_obj = event["error"]
            if isinstance(err_obj, dict):
                raw_code = err_obj.get("code") or err_obj.get("status")
                if isinstance(raw_code, int) and 400 <= raw_code < 600:
                    self.stream_error_status = raw_code
                self.stream_error = str(err_obj.get("message") or err_obj)[:500] or "upstream stream error"
            else:
                self.stream_error = str(err_obj)[:500] or "upstream stream error"
            return

        if str(event.get("type") or "") == "response.failed":
            resp_obj = event.get("response")
            resp_err: Any = None
            if isinstance(resp_obj, dict):
                resp_err = resp_obj.get("error")
                if not isinstance(resp_err, dict):
                    status_details = resp_obj.get("status_details")
                    if isinstance(status_details, dict):
                        resp_err = status_details.get("error")
            if isinstance(resp_err, dict):
                raw_code = resp_err.get("code") or resp_err.get("status")
                if isinstance(raw_code, int) and 400 <= raw_code < 600:
                    self.stream_error_status = raw_code
                self.stream_error = str(resp_err.get("message") or "response.failed")[:500]
            else:
                self.stream_error = "response.failed"
            return

        prompt_tok, comp_tok, total_tok = _extract_usage_tokens(event)
        if prompt_tok > 0 or comp_tok > 0 or total_tok > 0:
            if prompt_tok > 0:
                self.prompt_tokens = prompt_tok
            if comp_tok > 0:
                self.completion_tokens = comp_tok
            self.total_tokens = max(
                self.total_tokens,
                total_tok,
                self.prompt_tokens + self.completion_tokens,
            )
        cached_tok, cache_create_tok, reasoning_tok = _extract_usage_details(event)
        if cached_tok > 0:
            self.cached_tokens = max(self.cached_tokens, cached_tok)
        if cache_create_tok > 0:
            self.cache_creation_tokens = max(self.cache_creation_tokens, cache_create_tok)
        if reasoning_tok > 0:
            self.reasoning_tokens = max(self.reasoning_tokens, reasoning_tok)

        for choice in event.get("choices") or ():
            if not isinstance(choice, dict):
                continue
            if choice.get("finish_reason") == "error":
                self.stream_error = "upstream stream finish_reason=error"
                return
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue
            if self.ttft_ms is None and _has_meaningful_delta(delta):
                self.ttft_ms = (time.perf_counter() - self.t_start) * 1000.0
                self.ttft_wall = datetime.datetime.now(datetime.timezone.utc)
            for field_name in _MEANINGFUL_DELTA_FIELDS:
                delta_val = delta.get(field_name)
                if isinstance(delta_val, str) and delta_val:
                    self.output_chars += len(delta_val)
            tool_calls = delta.get("tool_calls")
            if isinstance(tool_calls, list) and tool_calls:
                self.output_chars += len(json.dumps(tool_calls, ensure_ascii=False))
            content = delta.get("content")
            if isinstance(content, str) and content and self._captured_output_chars < MAX_CAPTURED_OUTPUT_CHARS:
                remaining = MAX_CAPTURED_OUTPUT_CHARS - self._captured_output_chars
                snippet = content[:remaining]
                self.output_chunks.append(snippet)
                self._captured_output_chars += len(snippet)

    @staticmethod
    def _extract_error_message(data_str: str, *, preparsed_json: Any = _UNSET) -> str:
        if not data_str:
            return ""
        try:
            parsed = json.loads(data_str) if preparsed_json is _UNSET else preparsed_json
            if isinstance(parsed, dict):
                err = parsed.get("error")
                if isinstance(err, dict) and err.get("message"):
                    return str(err["message"])[:500]
                if parsed.get("message"):
                    return str(parsed["message"])[:500]
        except json.JSONDecodeError:
            pass
        return data_str[:500]


class GatewayRouter:
    """Executes chat completion and embedding calls with shielded lease conservation and failover."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        catalog: ModelCatalog,
        ledger: QuotaLedger,
        http_client: httpx.AsyncClient,
        telemetry: TelemetryRecorder,
        registry: ProviderRegistry | None = None,
        event_bus: GatewayEventBus | None = None,
        metrics: GatewayMetrics | None = None,
    ) -> None:
        self._config = config
        self._catalog = catalog
        self._ledger = ledger
        self._client = http_client
        self._telemetry = telemetry
        if registry is not None:
            self._registry = registry
        elif config.providers:
            self._registry = ProviderRegistry(specs=config.providers)
        else:
            self._registry = ProviderRegistry.builtin()
        self._event_bus = event_bus
        self._metrics = metrics
        self._known_secrets = _collect_known_secrets(config)
        self._stream_options_unsupported: OrderedDict[tuple[str, str], float] = OrderedDict()
        self._stream_keepalive_seconds = STREAM_KEEPALIVE_INTERVAL_SECONDS

    def resolve_targets(self, requested_model: str) -> list[tuple[str, str]]:
        """Resolve a user-chosen model ID into [(provider, canonical_model_id), ...]."""
        return self._catalog.resolve(
            requested_model,
            self._config.accounts,
            providers=self._config.providers or None,
        )

    def _supports_stream_options_cached(self, provider: str, model: str) -> bool:
        key = (provider, model)
        expires_at = self._stream_options_unsupported.get(key)
        if expires_at is None:
            return True
        if time.monotonic() >= expires_at:
            self._stream_options_unsupported.pop(key, None)
            return True
        self._stream_options_unsupported.move_to_end(key)
        return False

    def _mark_stream_options_unsupported(self, provider: str, model: str) -> None:
        key = (provider, model)
        self._stream_options_unsupported[key] = time.monotonic() + STREAM_OPTIONS_CACHE_TTL_SECONDS
        self._stream_options_unsupported.move_to_end(key)
        while len(self._stream_options_unsupported) > STREAM_OPTIONS_CACHE_MAXLEN:
            self._stream_options_unsupported.popitem(last=False)

    def _spec_for_lease(self, lease: CandidateLease) -> ProviderSpec:
        spec = self._registry.get_spec(lease.account.provider)
        if spec is not None:
            return spec
        return ProviderSpec(slug=lease.account.provider, protocol=lease.account.protocol)

    def _is_known_model(self, model_id: str) -> bool:
        return model_id in self._config.model_limits or model_id in self._catalog._models

    def _response_headers(self, lease: CandidateLease, attempts: int) -> dict[str, str]:
        return {
            "x-gateway-provider": lease.account.provider,
            "x-gateway-model": lease.model,
            "x-gateway-account": lease.account.id,
            "x-gateway-attempts": str(attempts),
        }

    def _scrub(self, text: str) -> str:
        return scrub_secrets(text, known_secrets=self._known_secrets)

    def _sanitize_error_payload(self, raw_body: Any, fallback_text: str) -> dict[str, Any]:
        safe_fallback = self._scrub(fallback_text[:500]) or "Upstream request failed."
        if isinstance(raw_body, dict):
            err = raw_body.get("error")
            if isinstance(err, dict):
                clean_err: dict[str, Any] = {
                    "message": self._scrub(str(err.get("message") or safe_fallback)[:500]),
                    "type": (
                        self._scrub(str(err["type"])[:128])
                        if err.get("type") is not None
                        else "upstream_error"
                    ),
                }
                if err.get("code") is not None:
                    code_val = err["code"]
                    clean_err["code"] = (
                        self._scrub(code_val[:128]) if isinstance(code_val, str) else code_val
                    )
                if err.get("param") is not None:
                    clean_err["param"] = self._scrub(str(err["param"])[:128])
                return {"error": clean_err}
            if isinstance(err, str) and err:
                return {"error": {"message": self._scrub(err[:500]), "type": "upstream_error"}}
            if isinstance(raw_body.get("message"), str) and raw_body["message"]:
                return {"error": {"message": self._scrub(raw_body["message"][:500]), "type": "upstream_error"}}
        return {"error": {"message": safe_fallback, "type": "upstream_error"}}

    def _safe_error_json(self, resp: httpx.Response) -> dict[str, Any]:
        try:
            body = resp.json()
        except ValueError:
            body = None
        return self._sanitize_error_payload(body, resp.text)

    def _parse_error_bytes(self, raw: bytes, fallback: str) -> dict[str, Any]:
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError:
            body = None
        return self._sanitize_error_payload(body, fallback)

    def _emit_failover(
        self,
        *,
        request_id: str,
        lease: CandidateLease,
        status_code: int,
        reason: str,
        attempt: int,
        stream: bool,
        cooldown_seconds: float | None = None,
    ) -> None:
        if self._metrics is not None:
            self._metrics.record_failover(provider=lease.account.provider, reason=reason)
        if self._event_bus is not None:
            self._event_bus.publish(
                "failover.triggered",
                request_id=request_id,
                provider=lease.account.provider,
                account_id=lease.account.id,
                quota_group=lease.account.quota_group,
                resolved_model=lease.model,
                status_code=status_code,
                attempts=attempt,
                stream=stream,
                cooldown_seconds=cooldown_seconds,
                reason=reason,
            )

    def _record_outcome(
        self,
        *,
        endpoint: str,
        telemetry_name: str,
        request_id: str,
        lease: CandidateLease | None,
        requested_model: str,
        input_payload: Any,
        output_payload: Any,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        latency_ms: float,
        ttft_ms: float | None,
        ttft_wall: datetime.datetime | None,
        start_ns: int,
        end_ns: int,
        attempts: int,
        stream: bool,
        status_code: int,
        outcome: str,
        error: str | None,
    ) -> None:
        provider = lease.account.provider if lease is not None else ""
        resolved_model = lease.model if lease is not None else requested_model
        account_id = lease.account.id if lease is not None else ""
        quota_group = lease.account.quota_group if lease is not None else ""
        key_fp = lease.account.key_fingerprint if lease is not None else ""

        if self._metrics is not None and provider:
            self._metrics.record_request(
                endpoint=endpoint,
                provider=provider,
                model=resolved_model,
                known_model=self._is_known_model(resolved_model),
                stream=stream,
                outcome=outcome,
                duration_ms=latency_ms,
                ttft_ms=ttft_ms,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
            )

        if self._event_bus is not None:
            event_type = "request.completed" if outcome == "success" else "request.failed"
            self._event_bus.publish(
                event_type,
                request_id=request_id,
                provider=provider,
                account_id=account_id,
                quota_group=quota_group,
                requested_model=requested_model,
                resolved_model=resolved_model,
                status_code=status_code,
                attempts=attempts,
                stream=stream,
                ttft_ms=round(ttft_ms, 2) if ttft_ms is not None else None,
                latency_ms=round(latency_ms, 2),
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                reason=self._scrub(error[:200]) if error else "",
            )

        if lease is not None:
            self._telemetry.record_generation(
                name=telemetry_name,
                requested_model=requested_model,
                resolved_model=resolved_model,
                provider=provider,
                account_id=account_id,
                quota_group=quota_group,
                input_payload=input_payload,
                output_payload=output_payload,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                latency_ms=latency_ms,
                ttft_ms=ttft_ms,
                attempts=attempts,
                stream=stream,
                error=error,
                start_ns=start_ns,
                end_ns=end_ns,
                ttft_wall=ttft_wall,
                request_id=request_id,
                key_fingerprint=key_fp,
            )

    def _raise_exhausted(
        self,
        *,
        requested_model: str,
        targets: list[tuple[str, str]],
        last_status: int | None,
        last_error: str,
        last_lease: CandidateLease | None = None,
        attempts_made: int = 0,
    ) -> None:
        safe_model = self._scrub(requested_model)
        if not targets:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": f"Unknown model '{safe_model}' and no matching provider configured.",
                        "type": "invalid_request_error",
                        "code": "model_not_found",
                    }
                },
            )
        status = last_status if last_status in (400, 404, 429, 502) else 503
        safe_error = self._scrub(last_error[:300]) or "all matching keys cooling down or exhausted"
        headers = self._response_headers(last_lease, attempts_made) if last_lease is not None else None
        raise HTTPException(
            status_code=status,
            detail={
                "error": {
                    "message": f"No eligible key capacity left for '{safe_model}'. Last upstream error: {safe_error}",
                    "type": "rate_limit_error" if status == 429 else "upstream_error",
                    "code": "keys_exhausted",
                }
            },
            headers=headers,
        )

    async def _enforce_principal_access_and_limits(
        self,
        *,
        principal: ClientPrincipal | None,
        targets: list[tuple[str, str]],
        requested_model: str,
        estimated_tokens: int,
    ) -> tuple[list[tuple[str, str]], str | None, str | None]:
        if principal is None:
            return targets, None, None

        filtered_targets, denial_reason = filter_targets_for_acl(
            targets,
            allowed_models=principal.allowed_models,
            allowed_providers=principal.allowed_providers,
            registry=self._registry,
            known_specs=self._config.providers.keys(),
        )
        if denial_reason is not None:
            safe_model = self._scrub(requested_model)
            message = (
                f"API token is not allowed to use any matching provider for model '{safe_model}'."
                if denial_reason == "provider_not_allowed"
                else f"API token is not allowed to access model '{safe_model}'."
            )
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "message": message,
                        "type": "permission_error",
                        "code": denial_reason,
                    }
                },
            )

        ok, limit_info = await self._ledger.check_and_reserve_client_token(
            principal=principal,
            estimated_tokens=estimated_tokens,
        )
        if not ok:
            info = limit_info or {}
            status = int(info.get("status") or 429)
            code = str(info.get("code") or "token_rate_limited")
            err_type = "authentication_error" if status == 401 else "rate_limit_error"
            headers = (
                {"Retry-After": str(info["retry_after"])}
                if info.get("retry_after") is not None
                else None
            )
            raise HTTPException(
                status_code=status,
                detail={
                    "error": {
                        "message": str(info.get("message") or "API token rate limit or budget exceeded."),
                        "type": err_type,
                        "code": code,
                    }
                },
                headers=headers,
            )

        pt_date = limit_info.get("pt_date") if isinstance(limit_info, dict) else None
        reservation_id = limit_info.get("reservation_id") if isinstance(limit_info, dict) else None
        return filtered_targets, pt_date, reservation_id

    async def _record_principal_tokens(
        self,
        principal: ClientPrincipal | None,
        total_tokens: int,
        *,
        reservation_id: str | None = None,
    ) -> None:
        if principal is None:
            return
        if total_tokens <= 0 and not reservation_id:
            return
        await self._ledger.record_client_token_usage(
            token_id=principal.key_id,
            total_tokens=total_tokens,
            reservation_id=reservation_id,
        )

    async def _release_principal_reservation(
        self,
        principal: ClientPrincipal | None,
        *,
        pt_date: str | None,
        reservation_id: str | None,
        rollback_request_count: bool,
    ) -> None:
        if principal is None:
            return
        if not rollback_request_count and not reservation_id:
            return
        await self._ledger.rollback_client_token_reservation(
            token_id=principal.key_id,
            pt_date=pt_date,
            reservation_id=reservation_id,
            rollback_request_count=rollback_request_count,
        )

    async def handle_chat_completions(
        self,
        payload: dict[str, Any],
        request: Request | None = None,
        *,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse | SafeStreamingResponse:
        """Route a chat completion request across eligible keys of the resolved provider."""
        requested_model = str(payload.get("model", "")).strip()
        if not requested_model:
            raise HTTPException(
                status_code=400,
                detail={"error": {"message": "Missing required field 'model'.", "type": "invalid_request_error"}},
            )

        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )

        is_stream = bool(payload.get("stream", False))
        if _is_heavy_token_estimation_payload(payload):
            est_tokens = await asyncio.to_thread(estimate_request_tokens, payload)
            prompt_tokens_est = (
                await asyncio.to_thread(estimate_request_tokens, payload, include_output=False)
                if is_stream
                else 0
            )
        else:
            est_tokens = estimate_request_tokens(payload)
            prompt_tokens_est = estimate_request_tokens(payload, include_output=False) if is_stream else 0
        targets, reserved_pt_date, reservation_id = await self._enforce_principal_access_and_limits(
            principal=principal,
            targets=targets,
            requested_model=requested_model,
            estimated_tokens=est_tokens,
        )

        request_id = _request_id_from(request)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        excluded: set[tuple[str, str]] = set()
        last_status: int | None = None
        last_error = ""
        last_lease: CandidateLease | None = None
        attempts_made = 0
        t_start = time.perf_counter()
        start_ns = time.time_ns()
        reservation_settled = False
        handed_off_stream = False

        try:
            for attempt in range(1, max_attempts + 1):
                lease = await self._ledger.acquire_next_lease(
                    targets=targets,
                    config=self._config,
                    estimated_tokens=est_tokens,
                    excluded_pairs=excluded,
                )
                if lease is None:
                    break

                attempts_made = attempt
                last_lease = lease
                excluded.add((lease.account.id, lease.model))
                if not is_stream:
                    result, last_status, last_error = await self._execute_non_streaming_chat(
                        payload=payload,
                        lease=lease,
                        requested_model=requested_model,
                        request_id=request_id,
                        attempt=attempt,
                        t_start=t_start,
                        start_ns=start_ns,
                        principal=principal,
                        reservation_id=reservation_id,
                    )
                    if result is not None:
                        reservation_settled = True
                        return result
                    continue

                stream_result, last_status, last_error = await self._execute_streaming_chat_handshake(
                    payload=payload,
                    request=request,
                    lease=lease,
                    requested_model=requested_model,
                    request_id=request_id,
                    attempt=attempt,
                    t_start=t_start,
                    start_ns=start_ns,
                    principal=principal,
                    reservation_id=reservation_id,
                    prompt_tokens_est=prompt_tokens_est,
                )
                if stream_result is not None:
                    handed_off_stream = isinstance(stream_result, SafeStreamingResponse)
                    reservation_settled = True
                    return stream_result

            await self._release_principal_reservation(
                principal,
                pt_date=reserved_pt_date,
                reservation_id=reservation_id,
                rollback_request_count=(attempts_made == 0),
            )
            reservation_settled = True
        except BaseException:
            if not handed_off_stream and not reservation_settled:
                with anyio.CancelScope(shield=True):
                    await self._release_principal_reservation(
                        principal,
                        pt_date=reserved_pt_date,
                        reservation_id=reservation_id,
                        rollback_request_count=(attempts_made == 0),
                    )
                    reservation_settled = True
            raise

        dt_ms = (time.perf_counter() - t_start) * 1000.0
        self._record_outcome(
            endpoint="chat.completions",
            telemetry_name="chat.completions",
            request_id=request_id,
            lease=last_lease,
            requested_model=requested_model,
            input_payload=payload.get("messages"),
            output_payload=None,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=dt_ms,
            ttft_ms=None,
            ttft_wall=None,
            start_ns=start_ns,
            end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
            attempts=attempts_made,
            stream=is_stream,
            status_code=last_status or 503,
            outcome="error",
            error=last_error or "keys_exhausted",
        )
        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
            last_lease=last_lease,
            attempts_made=attempts_made,
        )
        raise AssertionError("unreachable")

    async def _execute_non_streaming_attempt(
        self,
        *,
        endpoint: str,
        telemetry_name: str,
        upstream_req: Any,
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        attempt: int,
        t_start: float,
        start_ns: int,
        input_payload: Any,
        output_extractor: Callable[[dict[str, Any]], Any],
        track_completion_tokens: bool,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
    ) -> tuple[JSONResponse | None, int | None, str]:
        lease_settled = False
        try:
            try:
                resp = await self._client.post(
                    upstream_req.url,
                    headers=upstream_req.headers,
                    json=upstream_req.json_body,
                )
            except httpx.HTTPError as exc:
                safe_err = self._scrub(str(exc))
                with anyio.CancelScope(shield=True):
                    cooldown = await self._ledger.mark_failure(lease, status_code=0, error_text=safe_err)
                    lease_settled = True
                self._emit_failover(
                    request_id=request_id,
                    lease=lease,
                    status_code=0,
                    reason="http_error",
                    attempt=attempt,
                    stream=False,
                    cooldown_seconds=cooldown,
                )
                return None, 503, safe_err

            if resp.status_code == 200:
                try:
                    data = resp.json()
                    if not isinstance(data, dict):
                        raise ValueError("Upstream JSON response must be an object")
                except (ValueError, TypeError) as exc:
                    safe_err = self._scrub(f"Invalid upstream JSON: {exc}")
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(lease, status_code=502, error_text=safe_err)
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=502,
                        reason="invalid_json",
                        attempt=attempt,
                        stream=False,
                        cooldown_seconds=cooldown,
                    )
                    return None, 502, safe_err

                prompt_tok, comp_tok, total_tok = _extract_usage_tokens(data)
                if not track_completion_tokens:
                    comp_tok = 0
                with anyio.CancelScope(shield=True):
                    await self._ledger.commit_success(lease, actual_tokens=total_tok or None)
                    await self._record_principal_tokens(
                        principal,
                        total_tok,
                        reservation_id=reservation_id,
                    )
                    lease_settled = True

                dt_ms = (time.perf_counter() - t_start) * 1000.0
                self._record_outcome(
                    endpoint=endpoint,
                    telemetry_name=telemetry_name,
                    request_id=request_id,
                    lease=lease,
                    requested_model=requested_model,
                    input_payload=input_payload,
                    output_payload=output_extractor(data),
                    prompt_tokens=prompt_tok,
                    completion_tokens=comp_tok,
                    total_tokens=total_tok,
                    latency_ms=dt_ms,
                    ttft_ms=None,
                    ttft_wall=None,
                    start_ns=start_ns,
                    end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                    attempts=attempt,
                    stream=False,
                    status_code=200,
                    outcome="success",
                    error=None,
                )
                return (
                    JSONResponse(
                        content=data,
                        status_code=200,
                        headers=self._response_headers(lease, attempt),
                    ),
                    200,
                    "",
                )

            if 300 <= resp.status_code < 400:
                redirect_err = f"Unexpected upstream redirect HTTP {resp.status_code}"
                with anyio.CancelScope(shield=True):
                    cooldown = await self._ledger.mark_failure(lease, status_code=502, error_text=redirect_err)
                    lease_settled = True
                self._emit_failover(
                    request_id=request_id,
                    lease=lease,
                    status_code=502,
                    reason="upstream_redirect",
                    attempt=attempt,
                    stream=False,
                    cooldown_seconds=cooldown,
                )
                return None, 502, redirect_err

            safe_err = self._scrub(resp.text[:500])
            if resp.status_code in RETRYABLE_STATUS_CODES:
                retry_after = parse_retry_after(resp.headers.get("retry-after"))
                with anyio.CancelScope(shield=True):
                    cooldown = await self._ledger.mark_failure(
                        lease,
                        status_code=resp.status_code,
                        error_text=safe_err,
                        retry_after_seconds=retry_after,
                        account_wide=(resp.status_code in (401, 403)),
                    )
                    lease_settled = True
                self._emit_failover(
                    request_id=request_id,
                    lease=lease,
                    status_code=resp.status_code,
                    reason=f"http_{resp.status_code}",
                    attempt=attempt,
                    stream=False,
                    cooldown_seconds=cooldown,
                )
                return None, resp.status_code, safe_err

            with anyio.CancelScope(shield=True):
                await self._ledger.release_without_commit(lease)
                await self._record_principal_tokens(
                    principal,
                    0,
                    reservation_id=reservation_id,
                )
                lease_settled = True
            dt_ms = (time.perf_counter() - t_start) * 1000.0
            self._record_outcome(
                endpoint=endpoint,
                telemetry_name=telemetry_name,
                request_id=request_id,
                lease=lease,
                requested_model=requested_model,
                input_payload=input_payload,
                output_payload=None,
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                latency_ms=dt_ms,
                ttft_ms=None,
                ttft_wall=None,
                start_ns=start_ns,
                end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                attempts=attempt,
                stream=False,
                status_code=resp.status_code,
                outcome="error",
                error=safe_err,
            )
            return (
                JSONResponse(
                    content=self._safe_error_json(resp),
                    status_code=resp.status_code,
                    headers=self._response_headers(lease, attempt),
                ),
                resp.status_code,
                safe_err,
            )
        except BaseException:
            if not lease_settled:
                with anyio.CancelScope(shield=True):
                    await self._ledger.release_without_commit(lease)
                    lease_settled = True
            raise

    async def _execute_non_streaming_chat(
        self,
        *,
        payload: dict[str, Any],
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        attempt: int,
        t_start: float,
        start_ns: int,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
    ) -> tuple[JSONResponse | None, int | None, str]:
        adapter = self._registry.get_adapter(lease.account.protocol)
        spec = self._spec_for_lease(lease)
        upstream_req = adapter.build_chat_request(
            payload,
            lease.account,
            spec,
            lease.model,
            include_stream_usage=False,
        )
        return await self._execute_non_streaming_attempt(
            endpoint="chat.completions",
            telemetry_name="chat.completions",
            upstream_req=upstream_req,
            lease=lease,
            requested_model=requested_model,
            request_id=request_id,
            attempt=attempt,
            t_start=t_start,
            start_ns=start_ns,
            input_payload=payload.get("messages"),
            output_extractor=lambda data: data.get("choices"),
            track_completion_tokens=True,
            principal=principal,
            reservation_id=reservation_id,
        )

    async def _execute_streaming_chat_handshake(
        self,
        *,
        payload: dict[str, Any],
        request: Request | None,
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        attempt: int,
        t_start: float,
        start_ns: int,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
        prompt_tokens_est: int = 0,
    ) -> tuple[SafeStreamingResponse | JSONResponse | None, int | None, str]:
        adapter = self._registry.get_adapter(lease.account.protocol)
        spec = self._spec_for_lease(lease)
        include_stream_usage = self._supports_stream_options_cached(lease.account.provider, lease.model)
        lease_settled = False
        lease_handed_off = False
        upstream_resp: httpx.Response | None = None

        try:
            while True:
                upstream_req = adapter.build_chat_request(
                    payload,
                    lease.account,
                    spec,
                    lease.model,
                    include_stream_usage=include_stream_usage,
                )
                req = self._client.build_request(
                    upstream_req.method,
                    upstream_req.url,
                    headers=upstream_req.headers,
                    json=upstream_req.json_body,
                )
                try:
                    upstream_resp = await self._client.send(req, stream=True)
                except httpx.HTTPError as exc:
                    safe_err = self._scrub(str(exc))
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(lease, status_code=0, error_text=safe_err)
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=0,
                        reason="http_error",
                        attempt=attempt,
                        stream=True,
                        cooldown_seconds=cooldown,
                    )
                    return None, 503, safe_err

                if upstream_resp.status_code == 200:
                    if request is not None and await request.is_disconnected():
                        with anyio.CancelScope(shield=True):
                            await upstream_resp.aclose()
                            await self._ledger.release_without_commit(lease)
                            await self._record_principal_tokens(
                                principal,
                                0,
                                reservation_id=reservation_id,
                            )
                            lease_settled = True
                        return (
                            JSONResponse(
                                content={
                                    "error": {
                                        "message": "Client disconnected before stream start.",
                                        "type": "client_disconnect",
                                        "code": "client_disconnect",
                                    }
                                },
                                status_code=499,
                            ),
                            499,
                            "client_disconnected",
                        )

                    response = self._build_streaming_response(
                        upstream_resp=upstream_resp,
                        lease=lease,
                        requested_model=requested_model,
                        request_id=request_id,
                        input_messages=payload.get("messages"),
                        t_start=t_start,
                        start_ns=start_ns,
                        attempts=attempt,
                        request=request,
                        principal=principal,
                        reservation_id=reservation_id,
                        prompt_tokens_est=prompt_tokens_est,
                    )
                    lease_handed_off = True
                    return response, 200, ""

                err_status = upstream_resp.status_code
                err_headers = upstream_resp.headers
                try:
                    err_bytes = await upstream_resp.aread()
                finally:
                    with anyio.CancelScope(shield=True):
                        await upstream_resp.aclose()
                        upstream_resp = None

                safe_err = self._scrub(err_bytes.decode("utf-8", errors="replace")[:500])

                if 300 <= err_status < 400:
                    redirect_err = f"Unexpected upstream redirect HTTP {err_status}"
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(lease, status_code=502, error_text=redirect_err)
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=502,
                        reason="upstream_redirect",
                        attempt=attempt,
                        stream=True,
                        cooldown_seconds=cooldown,
                    )
                    return None, 502, redirect_err

                if include_stream_usage and _is_stream_options_rejection(err_status, safe_err):
                    self._mark_stream_options_unsupported(lease.account.provider, lease.model)
                    include_stream_usage = False
                    continue

                if err_status in RETRYABLE_STATUS_CODES:
                    retry_after = parse_retry_after(err_headers.get("retry-after"))
                    with anyio.CancelScope(shield=True):
                        cooldown = await self._ledger.mark_failure(
                            lease,
                            status_code=err_status,
                            error_text=safe_err,
                            retry_after_seconds=retry_after,
                            account_wide=(err_status in (401, 403)),
                        )
                        lease_settled = True
                    self._emit_failover(
                        request_id=request_id,
                        lease=lease,
                        status_code=err_status,
                        reason=f"http_{err_status}",
                        attempt=attempt,
                        stream=True,
                        cooldown_seconds=cooldown,
                    )
                    return None, err_status, safe_err

                with anyio.CancelScope(shield=True):
                    await self._ledger.release_without_commit(lease)
                    await self._record_principal_tokens(
                        principal,
                        0,
                        reservation_id=reservation_id,
                    )
                    lease_settled = True
                dt_ms = (time.perf_counter() - t_start) * 1000.0
                self._record_outcome(
                    endpoint="chat.completions",
                    telemetry_name="chat.completions.stream",
                    request_id=request_id,
                    lease=lease,
                    requested_model=requested_model,
                    input_payload=payload.get("messages"),
                    output_payload=None,
                    prompt_tokens=0,
                    completion_tokens=0,
                    total_tokens=0,
                    latency_ms=dt_ms,
                    ttft_ms=None,
                    ttft_wall=None,
                    start_ns=start_ns,
                    end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                    attempts=attempt,
                    stream=True,
                    status_code=err_status,
                    outcome="error",
                    error=safe_err,
                )
                return (
                    JSONResponse(
                        content=self._parse_error_bytes(err_bytes, safe_err),
                        status_code=err_status,
                        headers=self._response_headers(lease, attempt),
                    ),
                    err_status,
                    safe_err,
                )
        except BaseException:
            if not lease_handed_off and not lease_settled:
                with anyio.CancelScope(shield=True):
                    if upstream_resp is not None:
                        try:
                            await upstream_resp.aclose()
                        except Exception:
                            pass
                    await self._ledger.release_without_commit(lease)
                    lease_settled = True
            raise

    def _build_streaming_response(
        self,
        *,
        upstream_resp: httpx.Response,
        lease: CandidateLease,
        requested_model: str,
        request_id: str,
        input_messages: Any,
        t_start: float,
        start_ns: int,
        attempts: int,
        request: Request | None,
        principal: ClientPrincipal | None = None,
        reservation_id: str | None = None,
        prompt_tokens_est: int = 0,
    ) -> SafeStreamingResponse:
        state = _SSEState(t_start=t_start)
        cleanup_state: dict[str, Any] = {
            "finalized": False,
            "clean_eof": False,
            "stream_error": None,
            "stream_error_status": 502,
            "client_disconnected": False,
            "gauge_active": False,
        }

        async def _finalize_stream(disconnected: bool = False) -> None:
            if cleanup_state["finalized"]:
                return
            cleanup_state["finalized"] = True
            if disconnected:
                cleanup_state["client_disconnected"] = True

            with anyio.CancelScope(shield=True):
                if cleanup_state["gauge_active"] and self._metrics is not None:
                    self._metrics.active_streams_gauge.labels(provider=lease.account.provider).dec()
                    cleanup_state["gauge_active"] = False

                try:
                    await upstream_resp.aclose()
                except Exception:
                    pass

                clean_eof = bool(cleanup_state["clean_eof"])
                err_msg: str | None = cleanup_state["stream_error"] or state.stream_error
                is_disconnected = bool(cleanup_state["client_disconnected"])
                observed_tokens = state.total_tokens or (state.prompt_tokens + state.completion_tokens)

                if observed_tokens > 0:
                    billed_tokens = observed_tokens
                elif (clean_eof and err_msg is None and not is_disconnected) or is_disconnected:
                    billed_tokens = max(1, prompt_tokens_est + (state.output_chars // 4))
                else:
                    billed_tokens = 0

                if clean_eof and err_msg is None and not is_disconnected:
                    await self._ledger.commit_success(
                        lease,
                        actual_tokens=(observed_tokens or billed_tokens) or None,
                        ttft_ms=state.ttft_ms,
                    )
                    outcome = "success"
                    status_code = 200
                elif err_msg is not None:
                    err_status = int(cleanup_state["stream_error_status"] or state.stream_error_status or 502)
                    await self._ledger.mark_failure(
                        lease,
                        status_code=err_status,
                        error_text=self._scrub(err_msg),
                    )
                    outcome = "error"
                    status_code = err_status
                else:
                    await self._ledger.release_without_commit(lease)
                    outcome = "client_disconnect" if is_disconnected else "error"
                    status_code = 499 if is_disconnected else 502
                    if err_msg is None and is_disconnected:
                        err_msg = "client_disconnected"

                await self._record_principal_tokens(
                    principal,
                    billed_tokens,
                    reservation_id=reservation_id,
                )

                dt_ms = (time.perf_counter() - t_start) * 1000.0
                self._record_outcome(
                    endpoint="chat.completions",
                    telemetry_name="chat.completions.stream",
                    request_id=request_id,
                    lease=lease,
                    requested_model=requested_model,
                    input_payload=input_messages,
                    output_payload="".join(state.output_chunks) if state.output_chunks else None,
                    prompt_tokens=state.prompt_tokens,
                    completion_tokens=state.completion_tokens,
                    total_tokens=state.total_tokens,
                    latency_ms=dt_ms,
                    ttft_ms=state.ttft_ms,
                    ttft_wall=state.ttft_wall,
                    start_ns=start_ns,
                    end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
                    attempts=attempts,
                    stream=True,
                    status_code=status_code,
                    outcome=outcome,
                    error=err_msg,
                )

        async def _stream_body() -> AsyncIterator[bytes]:
            byte_iter = upstream_resp.aiter_bytes().__aiter__()
            next_task: asyncio.Task[bytes] | None = None
            deadline = t_start + max(0.01, float(self._config.server.stream_total_timeout_seconds))
            lease_ttl = (
                (lease.expires_at - lease.acquired_at)
                if lease.expires_at > lease.acquired_at
                else DEFAULT_LEASE_TTL_SECONDS
            )
            heartbeat_interval = max(
                0.01,
                min(STREAM_LEASE_HEARTBEAT_INTERVAL_SECONDS, lease_ttl * 0.4),
            )
            last_heartbeat_perf = time.perf_counter()
            last_heartbeat_wall = time.time()

            async def _maybe_heartbeat() -> None:
                nonlocal last_heartbeat_perf, last_heartbeat_wall
                now_perf = time.perf_counter()
                now_wall = time.time()
                if (
                    (now_perf - last_heartbeat_perf) < heartbeat_interval
                    and (now_wall - last_heartbeat_wall) < heartbeat_interval
                ):
                    return
                last_heartbeat_perf = now_perf
                last_heartbeat_wall = now_wall
                try:
                    await self._ledger.heartbeat_lease(
                        lease,
                        reservation_id=reservation_id,
                    )
                except Exception:
                    pass

            if self._metrics is not None:
                self._metrics.active_streams_gauge.labels(provider=lease.account.provider).inc()
                cleanup_state["gauge_active"] = True

            try:
                while True:
                    if next_task is None:
                        next_task = asyncio.create_task(anext(byte_iter))

                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        cleanup_state["stream_error"] = "stream_total_timeout_exceeded"
                        cleanup_state["stream_error_status"] = 504
                        yield (
                            b'event: error\n'
                            b'data: {"error":{"message":"Stream timeout exceeded","type":"timeout_error","code":"stream_timeout"}}\n\n'
                        )
                        break

                    wait_timeout = min(self._stream_keepalive_seconds, remaining)
                    done, _ = await asyncio.wait({next_task}, timeout=wait_timeout)
                    if not done:
                        await _maybe_heartbeat()
                        yield b": keepalive\n\n"
                        continue

                    task = next_task
                    next_task = None
                    try:
                        chunk = task.result()
                    except StopAsyncIteration:
                        state.finish_eof()
                        cleanup_state["clean_eof"] = True
                        break

                    if not chunk:
                        continue
                    state.feed_chunk(chunk)
                    await _maybe_heartbeat()
                    yield chunk
            except (asyncio.CancelledError, GeneratorExit, ClientDisconnect):
                cleanup_state["client_disconnected"] = True
                raise
            except _SSELineTooLongError as exc:
                cleanup_state["stream_error"] = str(exc)
                cleanup_state["stream_error_status"] = 502
            except Exception as exc:
                cleanup_state["stream_error"] = self._scrub(str(exc)) or type(exc).__name__
                cleanup_state["stream_error_status"] = 502
            finally:
                with anyio.CancelScope(shield=True):
                    if next_task is not None:
                        if not next_task.done():
                            next_task.cancel()
                        try:
                            await next_task
                        except BaseException:
                            pass
                    await _finalize_stream(disconnected=bool(cleanup_state["client_disconnected"]))

        headers: dict[str, str] = {
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            **self._response_headers(lease, attempts),
        }
        http_version = str(request.scope.get("http_version", "1.1")) if request is not None else "1.1"
        if not http_version.startswith("2"):
            headers["Connection"] = "keep-alive"

        return SafeStreamingResponse(
            _stream_body(),
            on_close=_finalize_stream,
            media_type="text/event-stream",
            headers=headers,
        )

    async def handle_embeddings(
        self,
        payload: dict[str, Any],
        request: Request | None = None,
        *,
        principal: ClientPrincipal | None = None,
    ) -> JSONResponse:
        """Route an embeddings request across eligible keys of the resolved provider."""
        requested_model = str(payload.get("model", "")).strip()
        if not requested_model:
            raise HTTPException(
                status_code=400,
                detail={"error": {"message": "Missing required field 'model'.", "type": "invalid_request_error"}},
            )

        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )

        if _is_heavy_token_estimation_payload(payload):
            est_tokens = await asyncio.to_thread(estimate_request_tokens, payload, include_output=False)
        else:
            est_tokens = estimate_request_tokens(payload, include_output=False)
        targets, reserved_pt_date, reservation_id = await self._enforce_principal_access_and_limits(
            principal=principal,
            targets=targets,
            requested_model=requested_model,
            estimated_tokens=est_tokens,
        )

        request_id = _request_id_from(request)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        excluded: set[tuple[str, str]] = set()
        last_status: int | None = None
        last_error = ""
        last_lease: CandidateLease | None = None
        attempts_made = 0
        t_start = time.perf_counter()
        start_ns = time.time_ns()
        reservation_settled = False

        try:
            for attempt in range(1, max_attempts + 1):
                lease = await self._ledger.acquire_next_lease(
                    targets=targets,
                    config=self._config,
                    estimated_tokens=est_tokens,
                    excluded_pairs=excluded,
                )
                if lease is None:
                    break

                attempts_made = attempt
                last_lease = lease
                excluded.add((lease.account.id, lease.model))
                adapter = self._registry.get_adapter(lease.account.protocol)
                spec = self._spec_for_lease(lease)
                upstream_req = adapter.build_embeddings_request(payload, lease.account, spec, lease.model)
                result, last_status, last_error = await self._execute_non_streaming_attempt(
                    endpoint="embeddings",
                    telemetry_name="embeddings",
                    upstream_req=upstream_req,
                    lease=lease,
                    requested_model=requested_model,
                    request_id=request_id,
                    attempt=attempt,
                    t_start=t_start,
                    start_ns=start_ns,
                    input_payload=payload.get("input"),
                    output_extractor=lambda data: {
                        "embedding_count": len(data["data"]) if isinstance(data.get("data"), list) else 0
                    },
                    track_completion_tokens=False,
                    principal=principal,
                    reservation_id=reservation_id,
                )
                if result is not None:
                    reservation_settled = True
                    return result

            await self._release_principal_reservation(
                principal,
                pt_date=reserved_pt_date,
                reservation_id=reservation_id,
                rollback_request_count=(attempts_made == 0),
            )
            reservation_settled = True
        except BaseException:
            if not reservation_settled:
                with anyio.CancelScope(shield=True):
                    await self._release_principal_reservation(
                        principal,
                        pt_date=reserved_pt_date,
                        reservation_id=reservation_id,
                        rollback_request_count=(attempts_made == 0),
                    )
                    reservation_settled = True
            raise

        dt_ms = (time.perf_counter() - t_start) * 1000.0
        self._record_outcome(
            endpoint="embeddings",
            telemetry_name="embeddings",
            request_id=request_id,
            lease=last_lease,
            requested_model=requested_model,
            input_payload=payload.get("input"),
            output_payload=None,
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=dt_ms,
            ttft_ms=None,
            ttft_wall=None,
            start_ns=start_ns,
            end_ns=start_ns + max(0, int(round(dt_ms * 1_000_000.0))),
            attempts=attempts_made,
            stream=False,
            status_code=last_status or 503,
            outcome="error",
            error=last_error or "keys_exhausted",
        )
        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
            last_lease=last_lease,
            attempts_made=attempts_made,
        )
        raise AssertionError("unreachable")

    async def list_models_payload(
        self,
        *,
        refresh: bool = False,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        """Return the live model catalog across all configured providers."""
        await self._catalog.ensure_fresh(self._config.accounts, self._client, force=refresh)
        return self._catalog.list_openai_payload(
            self._config.accounts,
            fallback_models=list(self._config.model_limits.keys()),
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            config=self._config,
        )

    async def get_model_payload(
        self,
        model_id: str,
        *,
        refresh: bool = False,
        allowed_models: Iterable[str] | None = None,
        allowed_providers: Iterable[str] | None = None,
    ) -> dict[str, Any] | None:
        """Return a single model entry by exact id or models/{id} shorthand."""
        await self._catalog.ensure_fresh(self._config.accounts, self._client, force=refresh)
        return self._catalog.get_model(
            model_id,
            self._config.accounts,
            allowed_models=allowed_models,
            allowed_providers=allowed_providers,
            config=self._config,
        )
