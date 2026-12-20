"""Cloudflare Workers AI Tier 1 adapter (/ai/models/search + OpenAI /ai/v1 inference)."""

from __future__ import annotations

import codecs
import json
import re
import time
import uuid
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from typing import Any

from minusgateway.models import AccountSlot, CatalogModel, ProviderSpec
from minusgateway.providers.adapters.openai_compat import OpenAICompatAdapter
from minusgateway.providers.base import UpstreamRequest
from minusgateway.sse import MAX_SSE_LINE_BYTES

_MAX_TOOL_BUFFER_CHARS = 65536
_TAG_TOOL_RE = re.compile(r"<(?:tools|tool_call)>\s*(.*?)\s*</(?:tools|tool_call)>", re.DOTALL | re.IGNORECASE)
_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)
_JSON_DECODER = json.JSONDecoder()


def extract_allowed_tool_names(tools: Any) -> frozenset[str]:
    """Extract valid OpenAI function tool names from a chat request's tools array."""
    if not isinstance(tools, list):
        return frozenset()
    names: set[str] = set()
    for item in tools:
        if not isinstance(item, dict):
            continue
        if item.get("type") not in (None, "function"):
            continue
        fn = item.get("function")
        if isinstance(fn, dict):
            raw_name = fn.get("name")
            if isinstance(raw_name, str) and raw_name.strip():
                names.add(raw_name.strip())
    return frozenset(names)


def _coerce_tool_call_dict(
    obj: Any,
    allowed_tools: AbstractSet[str],
) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        return None
    raw_name = obj.get("name")
    if not isinstance(raw_name, str):
        return None
    name = raw_name.strip()
    if not name or name not in allowed_tools:
        return None
    if "arguments" not in obj:
        return None
    raw_args = obj["arguments"]
    if isinstance(raw_args, dict):
        args_str = json.dumps(raw_args, ensure_ascii=False)
    elif isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            args_str = "{}"
        else:
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                return None
            if not isinstance(parsed, dict):
                return None
            args_str = stripped
    else:
        return None
    return {
        "id": f"call_{uuid.uuid4().hex[:24]}",
        "type": "function",
        "function": {"name": name, "arguments": args_str},
    }


def _extract_calls_from_json_text(
    snippet: str,
    allowed_tools: AbstractSet[str],
) -> list[dict[str, Any]]:
    stripped = snippet.strip()
    if not stripped:
        return []
    calls: list[dict[str, Any]] = []
    pos = 0
    length = len(stripped)
    while pos < length:
        while pos < length and stripped[pos] not in "{[":
            pos += 1
        if pos >= length:
            break
        try:
            obj, end = _JSON_DECODER.raw_decode(stripped, pos)
        except json.JSONDecodeError:
            pos += 1
            continue
        if isinstance(obj, dict):
            call = _coerce_tool_call_dict(obj, allowed_tools)
            if call is not None:
                calls.append(call)
                pos = end
                continue
        elif isinstance(obj, list):
            list_calls = [
                call
                for item in obj
                if (call := _coerce_tool_call_dict(item, allowed_tools)) is not None
            ]
            if list_calls and len(list_calls) == len(obj):
                calls.extend(list_calls)
                pos = end
                continue
        pos = end
    return calls


def _strip_matched_spans(text: str, spans: Iterable[tuple[int, int]]) -> str:
    ordered = sorted(spans)
    if not ordered:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in ordered:
        if start < cursor:
            continue
        parts.append(text[cursor:start])
        cursor = end
    parts.append(text[cursor:])
    return re.sub(r"\n{3,}", "\n\n", "".join(parts)).strip()


def parse_text_tool_calls(
    text: str,
    allowed_tools: AbstractSet[str],
) -> tuple[str, list[dict[str, Any]]]:
    """Extract allowlisted tool calls encoded as XML tags, fenced JSON, bare JSON, or prose + JSON."""
    if not text or not allowed_tools:
        return text, []

    matched_calls: list[dict[str, Any]] = []
    spans: list[tuple[int, int]] = []

    for match in _TAG_TOOL_RE.finditer(text):
        extracted = _extract_calls_from_json_text(match.group(1), allowed_tools)
        if extracted:
            matched_calls.extend(extracted)
            spans.append((match.start(), match.end()))

    if matched_calls:
        return _strip_matched_spans(text, spans), matched_calls

    for match in _FENCED_JSON_RE.finditer(text):
        extracted = _extract_calls_from_json_text(match.group(1), allowed_tools)
        if extracted:
            matched_calls.extend(extracted)
            spans.append((match.start(), match.end()))

    if matched_calls:
        return _strip_matched_spans(text, spans), matched_calls

    pos = 0
    length = len(text)
    while pos < length:
        brace = text.find("{", pos)
        bracket = text.find("[", pos)
        candidates = [idx for idx in (brace, bracket) if idx != -1]
        if not candidates:
            break
        start = min(candidates)
        try:
            obj, end = _JSON_DECODER.raw_decode(text, start)
        except json.JSONDecodeError:
            pos = start + 1
            continue
        if isinstance(obj, dict):
            call = _coerce_tool_call_dict(obj, allowed_tools)
            if call is not None:
                matched_calls.append(call)
                spans.append((start, end))
        elif isinstance(obj, list) and obj:
            list_calls = [
                call
                for item in obj
                if (call := _coerce_tool_call_dict(item, allowed_tools)) is not None
            ]
            if len(list_calls) == len(obj):
                matched_calls.extend(list_calls)
                spans.append((start, end))
        pos = end

    if not matched_calls:
        return text, []
    return _strip_matched_spans(text, spans), matched_calls


def _normalize_cloudflare_messages(messages: Any) -> Any:
    if not isinstance(messages, list):
        return messages
    normalized: list[Any] = []
    changed = False
    for msg in messages:
        if isinstance(msg, dict) and msg.get("role") == "assistant" and msg.get("content") is None:
            normalized.append({**msg, "content": ""})
            changed = True
        else:
            normalized.append(msg)
    return normalized if changed else messages


def _sse_data_bytes(payload: dict[str, Any]) -> bytes:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")


class CloudflareToolCallStreamTranslator:
    """Translate text-encoded Cloudflare tool calls into OpenAI delta.tool_calls SSE events."""

    def __init__(self, allowed_tools: AbstractSet[str]) -> None:
        self._allowed_tools = frozenset(allowed_tools)
        self._decoder = codecs.getincrementaldecoder("utf-8-sig")("replace")
        self._byte_buf = bytearray()
        self._event_type = ""
        self._data_lines: list[str] = []
        self._text_parts: list[str] = []
        self._buffered_chars = 0
        self._passthrough = False
        self._flushed = False
        self._last_id: str = f"chatcmpl-{uuid.uuid4().hex[:24]}"
        self._last_model: str = ""
        self._last_created: int = int(time.time())
        self._last_finish_reason: str | None = None
        self._role_emitted = False

    def feed(self, chunk: bytes) -> bytes:
        """Process incoming SSE bytes and return translated SSE bytes."""
        if not chunk:
            return b""
        if self._passthrough:
            return chunk
        self._byte_buf.extend(chunk)
        out = bytearray()
        self._drain_lines(out, eof=False)
        return bytes(out)

    def flush(self) -> bytes:
        """Flush any buffered text/tool calls prior to emitting the final usage frame or [DONE]."""
        out = bytearray()
        if not self._passthrough:
            self._drain_lines(out, eof=True)
            if self._byte_buf:
                line = self._decoder.decode(bytes(self._byte_buf), final=True)
                self._byte_buf.clear()
                self._handle_line(line, out)
            else:
                tail = self._decoder.decode(b"", final=True)
                if tail:
                    self._handle_line(tail, out)
            self._flush_event(out)
        if not self._flushed and not self._passthrough:
            self._emit_buffered_turn(out)
        return bytes(out)

    def _drain_lines(self, out: bytearray, *, eof: bool) -> None:
        pos = 0
        buf = self._byte_buf
        buf_len = len(buf)
        while pos < buf_len:
            cr = buf.find(b"\r", pos)
            lf = buf.find(b"\n", pos)
            if cr == -1 and lf == -1:
                break
            if lf != -1 and (cr == -1 or lf < cr):
                end = lf
                nxt = lf + 1
            else:
                if cr == buf_len - 1 and not eof:
                    break
                end = cr
                nxt = cr + 2 if (cr + 1 < buf_len and buf[cr + 1] == 0x0A) else cr + 1
            if (end - pos) > MAX_SSE_LINE_BYTES:
                self._switch_to_passthrough(out)
                out.extend(buf[pos:])
                buf.clear()
                return
            line = self._decoder.decode(bytes(buf[pos:end]), final=False)
            pos = nxt
            self._handle_line(line, out)
            if self._passthrough:
                if pos < buf_len:
                    out.extend(buf[pos:])
                buf.clear()
                return
        if pos > 0:
            del buf[:pos]

    def _handle_line(self, line: str, out: bytearray) -> None:
        if line == "":
            self._flush_event(out)
            return
        if line.startswith(":"):
            return
        if ":" in line:
            field_name, raw_val = line.split(":", 1)
            value = raw_val[1:] if raw_val.startswith(" ") else raw_val
        else:
            field_name, value = line, ""
        if field_name == "event":
            self._event_type = value.strip().lower()
        elif field_name == "data":
            self._data_lines.append(value)

    def _make_chunk(
        self,
        *,
        delta: dict[str, Any],
        finish_reason: str | None = None,
    ) -> bytes:
        return _sse_data_bytes(
            {
                "id": self._last_id,
                "object": "chat.completion.chunk",
                "created": self._last_created,
                "model": self._last_model,
                "choices": [
                    {
                        "index": 0,
                        "delta": delta,
                        "finish_reason": finish_reason,
                    }
                ],
            }
        )

    def _switch_to_passthrough(self, out: bytearray) -> None:
        if self._text_parts:
            delta: dict[str, Any] = {"content": "".join(self._text_parts)}
            if not self._role_emitted:
                delta["role"] = "assistant"
                self._role_emitted = True
            out.extend(self._make_chunk(delta=delta, finish_reason=None))
            self._text_parts.clear()
            self._buffered_chars = 0
        self._passthrough = True
        self._flushed = True

    def _emit_buffered_turn(self, out: bytearray) -> None:
        if self._flushed:
            return
        raw_text = "".join(self._text_parts)
        self._text_parts.clear()
        self._buffered_chars = 0
        self._flushed = True

        prose, calls = parse_text_tool_calls(raw_text, self._allowed_tools)
        if calls:
            if prose:
                delta_prose: dict[str, Any] = {"content": prose}
                if not self._role_emitted:
                    delta_prose["role"] = "assistant"
                    self._role_emitted = True
                out.extend(self._make_chunk(delta=delta_prose, finish_reason=None))
            indexed_calls = [{"index": idx, **call} for idx, call in enumerate(calls)]
            delta_tools: dict[str, Any] = {"tool_calls": indexed_calls}
            if not self._role_emitted:
                delta_tools["role"] = "assistant"
                self._role_emitted = True
            out.extend(self._make_chunk(delta=delta_tools, finish_reason=None))
            out.extend(self._make_chunk(delta={}, finish_reason="tool_calls"))
            return

        if raw_text:
            delta_text: dict[str, Any] = {"content": raw_text}
            if not self._role_emitted:
                delta_text["role"] = "assistant"
                self._role_emitted = True
            out.extend(self._make_chunk(delta=delta_text, finish_reason=None))
        if self._last_finish_reason is not None or raw_text:
            out.extend(self._make_chunk(delta={}, finish_reason=self._last_finish_reason or "stop"))

    def _flush_event(self, out: bytearray) -> None:
        if not self._data_lines and self._event_type != "error":
            self._event_type = ""
            return
        event_type = self._event_type
        data_str = "\n".join(self._data_lines).strip()
        self._event_type = ""
        self._data_lines.clear()

        if event_type == "error":
            out.extend(f"event: error\ndata: {data_str}\n\n".encode("utf-8"))
            self._flushed = True
            return
        if not data_str or data_str == "[DONE]":
            return
        try:
            event = json.loads(data_str)
        except json.JSONDecodeError:
            return
        if not isinstance(event, dict):
            return
        if event.get("error") is not None:
            out.extend(_sse_data_bytes(event))
            self._flushed = True
            return

        if isinstance(event.get("id"), str) and event["id"]:
            self._last_id = event["id"]
        if isinstance(event.get("model"), str) and event["model"]:
            self._last_model = event["model"]
        if isinstance(event.get("created"), int) and not isinstance(event.get("created"), bool):
            self._last_created = event["created"]

        choices = event.get("choices")
        if not isinstance(choices, list) or not choices:
            return
        choice = choices[0]
        if not isinstance(choice, dict):
            return
        raw_delta = choice.get("delta")
        delta: dict[str, Any] = raw_delta if isinstance(raw_delta, dict) else {}

        if isinstance(delta.get("tool_calls"), list) and delta["tool_calls"]:
            self._switch_to_passthrough(out)
            out.extend(_sse_data_bytes(event))
            return

        reasoning_delta: dict[str, Any] = {}
        for field_name in ("reasoning_content", "reasoning"):
            val = delta.get(field_name)
            if isinstance(val, str) and val:
                reasoning_delta[field_name] = val
        if reasoning_delta:
            if not self._role_emitted:
                reasoning_delta["role"] = "assistant"
                self._role_emitted = True
            out.extend(self._make_chunk(delta=reasoning_delta, finish_reason=None))

        content = delta.get("content")
        if isinstance(content, str) and content:
            self._text_parts.append(content)
            self._buffered_chars += len(content)
            if self._buffered_chars > _MAX_TOOL_BUFFER_CHARS:
                self._switch_to_passthrough(out)
                return

        finish_reason = choice.get("finish_reason")
        if isinstance(finish_reason, str) and finish_reason:
            self._last_finish_reason = finish_reason
            self._emit_buffered_turn(out)


class CloudflareAIAdapter(OpenAICompatAdapter):
    """Adapter supporting Cloudflare Workers AI catalog search and OpenAI-compatible inference."""

    protocol_name: str = "cloudflare-ai"

    def build_models_request(self, slot: AccountSlot, spec: ProviderSpec) -> UpstreamRequest:
        """Construct GET /ai/models/search for Cloudflare REST URLs, falling back to /models."""
        base = slot.base_url.rstrip("/")
        if base.endswith("/ai/v1"):
            url = f"{base[:-3]}/models/search?per_page=100"
        elif base.endswith("/ai"):
            url = f"{base}/models/search?per_page=100"
        else:
            url = f"{base}/models"

        return UpstreamRequest(
            method="GET",
            url=url,
            headers=self.build_headers(slot, spec),
            json_body=None,
        )

    def build_chat_request(
        self,
        payload: dict[str, Any],
        slot: AccountSlot,
        spec: ProviderSpec,
        canonical_model: str,
        *,
        include_stream_usage: bool,
    ) -> UpstreamRequest:
        """Construct POST /chat/completions with assistant null content normalized for Workers AI."""
        req = super().build_chat_request(
            payload,
            slot,
            spec,
            canonical_model,
            include_stream_usage=include_stream_usage,
        )
        if isinstance(req.json_body, dict) and "messages" in req.json_body:
            req.json_body["messages"] = _normalize_cloudflare_messages(req.json_body["messages"])
        return req

    def normalize_chat_response(
        self,
        data: dict[str, Any],
        allowed_tools: AbstractSet[str],
    ) -> dict[str, Any]:
        """Translate text-encoded tool calls in a non-streaming Workers AI response."""
        if not allowed_tools:
            return data
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            return data
        choice = choices[0]
        if not isinstance(choice, dict):
            return data
        message = choice.get("message")
        if not isinstance(message, dict) or message.get("tool_calls"):
            return data
        content = message.get("content")
        if not isinstance(content, str) or not content:
            return data
        prose, calls = parse_text_tool_calls(content, allowed_tools)
        if not calls:
            return data
        new_message = {**message, "content": prose or None, "tool_calls": calls}
        new_choice = {**choice, "message": new_message, "finish_reason": "tool_calls"}
        new_choices = [new_choice, *choices[1:]]
        return {**data, "choices": new_choices}

    def parse_models_response(self, payload: dict[str, Any], spec: ProviderSpec) -> list[CatalogModel]:
        """Parse Cloudflare /ai/models/search envelopes as well as OpenAI /models payloads."""
        if isinstance(payload.get("data"), list):
            return super().parse_models_response(payload, spec)

        items = payload.get("result")
        if not isinstance(items, list):
            return []

        models: list[CatalogModel] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("name") or item.get("id") or "").strip()
            if not model_id:
                continue

            metadata: dict[str, Any] = {}
            description = item.get("description")
            if isinstance(description, str) and description.strip():
                metadata["description"] = description.strip()

            task_obj = item.get("task")
            if isinstance(task_obj, dict) and task_obj.get("name"):
                metadata["task"] = str(task_obj["name"])

            properties = item.get("properties")
            if isinstance(properties, list):
                for prop in properties:
                    if not isinstance(prop, dict):
                        continue
                    if prop.get("property_id") == "context_window":
                        raw_ctx = prop.get("value")
                        if raw_ctx is None:
                            ctx_val = 0
                        else:
                            try:
                                ctx_val = int(raw_ctx)
                            except (TypeError, ValueError):
                                ctx_val = 0
                        if ctx_val > 0:
                            metadata["context_window"] = ctx_val
                        break

            models.append(
                CatalogModel(
                    id=model_id,
                    providers=[spec.slug],
                    owned_by=spec.slug,
                    created=1700000000,
                    metadata=metadata,
                )
            )
        return models
