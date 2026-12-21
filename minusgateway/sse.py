"""WHATWG SSE stream state machine, usage extraction, and shielded ASGI streaming response."""

from __future__ import annotations

import codecs
import datetime
import inspect
import json
import math
import time
from collections.abc import AsyncIterable, Awaitable, Callable, Iterable, Mapping
from typing import Any

import anyio
from fastapi.responses import StreamingResponse
from starlette.background import BackgroundTask
from starlette.requests import ClientDisconnect
from starlette.types import Receive, Scope, Send

MAX_SSE_LINE_BYTES = 1024 * 1024
MAX_CAPTURED_OUTPUT_CHARS = 4000

_MEANINGFUL_DELTA_FIELDS = ("content", "reasoning_content", "reasoning")
_UNSET = object()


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
        cache_read = _safe_nonneg_int(usage.get("cache_read_input_tokens"))
        cache_creation = _safe_nonneg_int(usage.get("cache_creation_input_tokens"))
        if usage.get("prompt_tokens") is not None:
            raw_prompt = _safe_nonneg_int(usage.get("prompt_tokens"))
            if (cache_read > 0 or cache_creation > 0) and raw_prompt < (cache_read + cache_creation):
                # Rationale: Mixed OpenAI/Anthropic payloads can carry uncached prompt_tokens
                # smaller than cache_read + cache_creation; preserve all components instead of dropping writes.
                prompt = raw_prompt + cache_read + cache_creation
            elif usage.get("input_tokens") is not None and (cache_read > 0 or cache_creation > 0):
                anth_sum = _safe_nonneg_int(usage.get("input_tokens")) + cache_read + cache_creation
                prompt = max(raw_prompt, anth_sum)
            else:
                prompt = raw_prompt
        else:
            # Anthropic input_tokens excludes cache_read/cache_creation; OpenAI Responses omits those two keys.
            uncached_input = _safe_nonneg_int(usage.get("input_tokens"))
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


def _extract_usage_details_ext(body: dict[str, Any]) -> tuple[int, int, int, int, bool]:
    """Return (cached_tokens, cache_creation_5m_tokens, cache_creation_1h_tokens, reasoning_tokens, reasoning_separate)."""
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

        creation_total = _safe_nonneg_int(usage.get("cache_creation_input_tokens"))
        creation_5m = creation_total
        creation_1h = 0
        creation_obj = usage.get("cache_creation")
        if isinstance(creation_obj, dict):
            ephemeral_5m = _safe_nonneg_int(creation_obj.get("ephemeral_5m_input_tokens"))
            ephemeral_1h = _safe_nonneg_int(creation_obj.get("ephemeral_1h_input_tokens"))
            if ephemeral_5m > 0 or ephemeral_1h > 0:
                creation_1h = ephemeral_1h
                remainder = max(0, creation_total - ephemeral_5m - ephemeral_1h)
                creation_5m = ephemeral_5m + remainder

        comp_details = usage.get("completion_tokens_details")
        output_details = usage.get("output_tokens_details")
        if isinstance(comp_details, dict):
            reasoning_raw = comp_details.get("reasoning_tokens")
        elif isinstance(output_details, dict):
            reasoning_raw = output_details.get("reasoning_tokens")
        else:
            reasoning_raw = None
        reasoning = _safe_nonneg_int(reasoning_raw)
        return cached, creation_5m, creation_1h, reasoning, False

    if um is not None:
        thoughts = _safe_nonneg_int(um.get("thoughtsTokenCount"))
        return (
            _safe_nonneg_int(um.get("cachedContentTokenCount")),
            0,
            0,
            thoughts,
            thoughts > 0,
        )

    return 0, 0, 0, 0, False


def _extract_usage_details(body: dict[str, Any]) -> tuple[int, int, int]:
    """Return (cached_tokens, cache_creation_tokens, reasoning_tokens) across OpenAI, Anthropic, Responses, and Gemini."""
    cached, creation_5m, creation_1h, reasoning, _ = _extract_usage_details_ext(body)
    return cached, creation_5m + creation_1h, reasoning


def _has_meaningful_delta(delta: dict[str, Any]) -> bool:
    for field_name in _MEANINGFUL_DELTA_FIELDS:
        val = delta.get(field_name)
        if isinstance(val, str) and val != "":
            return True
    tool_calls = delta.get("tool_calls")
    return isinstance(tool_calls, list) and len(tool_calls) > 0


async def invoke_on_close(
    callback: Callable[..., Any],
    disconnected: bool,
) -> None:
    """Invoke a sync or async stream cleanup callback with optional disconnected flag."""
    sig = inspect.signature(callback)
    accepts_arg = any(
        param.kind
        in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        )
        for param in sig.parameters.values()
    )
    result = callback(disconnected) if accepts_arg else callback()
    if inspect.isawaitable(result):
        await result


_invoke_on_close = invoke_on_close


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
                await invoke_on_close(self._on_close, self._disconnected)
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
        self.cache_creation_1h_tokens = 0
        self.reasoning_tokens = 0
        self.reasoning_separate = False
        self.finish_reason: str | None = None
        self.ttft_ms: float | None = None
        self.ttft_wall: datetime.datetime | None = None
        self.output_chunks: list[str] = []
        self._captured_output_chars = 0
        self.output_chars = 0
        self.stream_error: str | None = None
        self.stream_error_status = 502
        self.saw_done = False
        self.last_chunk_id: str | None = None
        self.last_chunk_model: str | None = None
        self.last_chunk_created: int | None = None

    @property
    def clean_protocol_eof(self) -> bool:
        """Return True only when an explicit protocol terminator or non-error finish_reason was seen."""
        if self.stream_error is not None:
            return False
        return self.saw_done or (self.finish_reason is not None and self.finish_reason != "error")

    def flush_pending(self) -> None:
        """Flush any buffered event lines without closing the incremental UTF-8 decoder."""
        self._flush_pending_event()

    def build_final_usage_chunk_bytes(
        self,
        *,
        fallback_id: str,
        fallback_model: str,
        cost_usd: float,
        cost_source: str | None = None,
    ) -> bytes:
        """Format a trailing OpenAI-compatible usage chunk with cached_tokens and USD cost."""
        extra_reasoning = self.reasoning_tokens if self.reasoning_separate else 0
        total_tokens = self.total_tokens or (self.prompt_tokens + self.completion_tokens + extra_reasoning)
        created_ts = (
            self.last_chunk_created if self.last_chunk_created is not None else int(time.time())
        )
        safe_cost = (
            float(cost_usd)
            if not isinstance(cost_usd, bool)
            and isinstance(cost_usd, (int, float))
            and math.isfinite(float(cost_usd))
            and float(cost_usd) >= 0.0
            else 0.0
        )
        usage_payload: dict[str, Any] = {
            "prompt_tokens": int(self.prompt_tokens),
            "completion_tokens": int(self.completion_tokens),
            "total_tokens": int(total_tokens),
            "prompt_tokens_details": {
                "cached_tokens": int(self.cached_tokens),
            },
            "cost": safe_cost,
        }
        total_cache_creation = self.cache_creation_tokens + self.cache_creation_1h_tokens
        if total_cache_creation > 0:
            usage_payload["cache_creation_input_tokens"] = int(total_cache_creation)
        if cost_source:
            usage_payload["cost_source"] = cost_source
        if self.reasoning_tokens > 0:
            usage_payload["completion_tokens_details"] = {
                "reasoning_tokens": int(self.reasoning_tokens),
            }
        payload = {
            "id": self.last_chunk_id or fallback_id,
            "object": "chat.completion.chunk",
            "created": created_ts,
            "model": self.last_chunk_model or fallback_model,
            "choices": [],
            "usage": usage_payload,
        }
        return f"data: {json.dumps(payload, ensure_ascii=False, allow_nan=False)}\n\n".encode("utf-8")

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
            self.finish_reason = "error"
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

        chunk_id = event.get("id")
        if isinstance(chunk_id, str) and chunk_id:
            self.last_chunk_id = chunk_id
        chunk_model = event.get("model")
        if isinstance(chunk_model, str) and chunk_model:
            self.last_chunk_model = chunk_model
        chunk_created = event.get("created")
        if isinstance(chunk_created, int) and not isinstance(chunk_created, bool):
            self.last_chunk_created = chunk_created

        if event.get("error") is not None:
            self.finish_reason = "error"
            err_obj = event["error"]
            if isinstance(err_obj, dict):
                raw_code = err_obj.get("code") or err_obj.get("status")
                if isinstance(raw_code, int) and 400 <= raw_code < 600:
                    self.stream_error_status = raw_code
                self.stream_error = str(err_obj.get("message") or err_obj)[:500] or "upstream stream error"
            else:
                self.stream_error = str(err_obj)[:500] or "upstream stream error"
            return

        ev_type_str = str(event.get("type") or "")
        if ev_type_str == "response.failed":
            self.finish_reason = "error"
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

        if ev_type_str == "response.completed" and self.finish_reason is None:
            self.finish_reason = "stop"
        elif ev_type_str == "response.incomplete" and self.finish_reason is None:
            self.finish_reason = "length"
        elif isinstance(event.get("delta"), dict):
            anth_stop = event["delta"].get("stop_reason")
            if isinstance(anth_stop, str) and anth_stop:
                self.finish_reason = anth_stop

        prompt_tok, comp_tok, total_tok = _extract_usage_tokens(event)
        if prompt_tok > 0 or comp_tok > 0 or total_tok > 0:
            if prompt_tok > 0:
                self.prompt_tokens = max(self.prompt_tokens, prompt_tok)
            if comp_tok > 0:
                self.completion_tokens = max(self.completion_tokens, comp_tok)
            self.total_tokens = max(
                self.total_tokens,
                total_tok,
                self.prompt_tokens + self.completion_tokens,
            )
        cached_tok, create_5m_tok, create_1h_tok, reasoning_tok, reasoning_sep = (
            _extract_usage_details_ext(event)
        )
        if cached_tok > 0:
            self.cached_tokens = max(self.cached_tokens, cached_tok)
        if create_5m_tok > 0:
            self.cache_creation_tokens = max(self.cache_creation_tokens, create_5m_tok)
        if create_1h_tok > 0:
            self.cache_creation_1h_tokens = max(self.cache_creation_1h_tokens, create_1h_tok)
        if reasoning_tok > 0:
            self.reasoning_tokens = max(self.reasoning_tokens, reasoning_tok)
            if reasoning_sep:
                self.reasoning_separate = True

        for choice in event.get("choices") or ():
            if not isinstance(choice, dict):
                continue
            raw_finish_reason = choice.get("finish_reason")
            if isinstance(raw_finish_reason, str) and raw_finish_reason:
                self.finish_reason = raw_finish_reason
                if raw_finish_reason == "error":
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


_SSE_DONE_DATA_PREFIX = b"data:"
_SSE_DONE_TOKEN = b"[DONE]"
_SSE_DONE_MAX_BUF_BYTES = 128


def _is_done_prefix(raw: bytes) -> bool:
    if len(raw) <= len(_SSE_DONE_DATA_PREFIX):
        return _SSE_DONE_DATA_PREFIX.startswith(raw)
    if not raw.startswith(_SSE_DONE_DATA_PREFIX):
        return False
    rest = raw[len(_SSE_DONE_DATA_PREFIX) :].lstrip(b" \t")
    if not rest:
        return True
    if len(rest) <= len(_SSE_DONE_TOKEN):
        return _SSE_DONE_TOKEN.startswith(rest)
    return rest.startswith(_SSE_DONE_TOKEN) and rest[len(_SSE_DONE_TOKEN) :].strip(b" \t") == b""


def _is_done_line(raw: bytes) -> bool:
    if not raw.startswith(_SSE_DONE_DATA_PREFIX):
        return False
    return raw[len(_SSE_DONE_DATA_PREFIX) :].strip(b" \t") == _SSE_DONE_TOKEN


class SSEDoneSplitter:
    """Split an SSE byte stream right before the line-start `data: [DONE]` sentinel."""

    def __init__(self) -> None:
        self._at_line_start = True
        self._buf = bytearray()
        self._done_seen = False

    def feed(self, chunk: bytes) -> tuple[bytes, bool, bytes]:
        """Return (before_done, saw_done_now, done_and_after) while buffering only potential [DONE] prefixes."""
        if not chunk or self._done_seen:
            return chunk, False, b""

        before = bytearray()
        idx = 0
        length = len(chunk)

        while idx < length:
            if not self._at_line_start:
                lf = chunk.find(b"\n", idx)
                cr = chunk.find(b"\r", idx)
                if lf == -1 and cr == -1:
                    before.extend(chunk[idx:])
                    break
                nl = lf if (cr == -1 or (lf != -1 and lf < cr)) else cr
                before.extend(chunk[idx : nl + 1])
                self._at_line_start = True
                idx = nl + 1
                continue

            if not self._buf and chunk[idx] in (0x0A, 0x0D):
                before.append(chunk[idx])
                idx += 1
                continue

            lf = chunk.find(b"\n", idx)
            cr = chunk.find(b"\r", idx)
            if lf == -1 and cr == -1:
                self._buf.extend(chunk[idx:])
                if len(self._buf) <= _SSE_DONE_MAX_BUF_BYTES and _is_done_prefix(bytes(self._buf)):
                    return bytes(before), False, b""
                before.extend(self._buf)
                self._buf.clear()
                self._at_line_start = False
                break

            nl = lf if (cr == -1 or (lf != -1 and lf < cr)) else cr
            self._buf.extend(chunk[idx:nl])
            if _is_done_line(bytes(self._buf)):
                after = bytes(self._buf) + chunk[nl:]
                self._buf.clear()
                self._done_seen = True
                return bytes(before), True, after
            before.extend(self._buf)
            before.append(chunk[nl])
            self._buf.clear()
            self._at_line_start = True
            idx = nl + 1

        return bytes(before), False, b""

    def flush_eof(self) -> tuple[bytes, bool, bytes]:
        """Flush any buffered bytes at clean stream EOF."""
        if not self._buf:
            return b"", False, b""
        pending = bytes(self._buf)
        self._buf.clear()
        if not self._done_seen and _is_done_line(pending):
            self._done_seen = True
            return b"", True, pending
        return pending, False, b""
