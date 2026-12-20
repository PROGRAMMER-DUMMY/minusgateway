"""Anthropic Messages API <-> OpenAI Chat Completions protocol translation."""

from __future__ import annotations

import codecs
import json
import uuid
from typing import Any

from minusgateway.sse import MAX_SSE_LINE_BYTES

_UNSET = object()

_THINKING_LOW_MAX_TOKENS = 4096
_THINKING_MEDIUM_MAX_TOKENS = 16384

_STOP_REASON_MAP: dict[str, str] = {
    "stop": "end_turn",
    "length": "max_tokens",
    "tool_calls": "tool_use",
    "function_call": "tool_use",
    "content_filter": "refusal",
    "abort": "error",
    "client_disconnected": "error",
    "error": "error",
}


def _extract_usage_fields(usage: dict[str, Any]) -> tuple[int, int, int, int]:
    """Return (input_tokens, output_tokens, cache_read_input_tokens, cache_creation_input_tokens)."""
    input_tokens = _safe_nonneg_int(
        usage.get("prompt_tokens") if usage.get("prompt_tokens") is not None else usage.get("input_tokens")
    )
    output_tokens = _safe_nonneg_int(
        usage.get("completion_tokens") if usage.get("completion_tokens") is not None else usage.get("output_tokens")
    )
    prompt_details = usage.get("prompt_tokens_details")
    if isinstance(prompt_details, dict) and prompt_details.get("cached_tokens") is not None:
        cache_read = _safe_nonneg_int(prompt_details.get("cached_tokens"))
    else:
        cache_read = _safe_nonneg_int(usage.get("cache_read_input_tokens"))
    cache_creation = _safe_nonneg_int(usage.get("cache_creation_input_tokens"))
    return input_tokens, output_tokens, cache_read, cache_creation


def _safe_nonneg_int(val: Any) -> int:
    if val is None or isinstance(val, bool):
        return 0
    try:
        result = int(val)
        return result if result >= 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _normalize_message_id(raw_id: Any) -> str:
    if isinstance(raw_id, str) and raw_id:
        if raw_id.startswith("msg_"):
            return raw_id
        if raw_id.startswith("chatcmpl-"):
            return f"msg_{raw_id.removeprefix('chatcmpl-')}"
        return f"msg_{raw_id}"
    return f"msg_{uuid.uuid4().hex[:24]}"


def _extract_reasoning_text(obj: dict[str, Any]) -> str | None:
    for field_name in ("reasoning_content", "reasoning"):
        val = obj.get(field_name)
        if isinstance(val, str) and val != "":
            return val
    return None


def _format_sse_event(event_name: str, payload: dict[str, Any]) -> bytes:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event_name}\ndata: {encoded}\n\n".encode("utf-8")


def _extract_system_text(system: Any) -> str:
    if isinstance(system, str):
        return system
    if isinstance(system, list):
        parts: list[str] = []
        for item in system:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and item.get("type") == "text":
                text = item.get("text")
                if isinstance(text, str):
                    parts.append(text)
            elif not isinstance(item, dict):
                raise ValueError("system list items must be strings or dicts")
        return "\n\n".join(parts)
    raise ValueError("system must be a string or list of text blocks")


def _image_block_to_openai(block: dict[str, Any]) -> dict[str, Any]:
    source = block.get("source")
    if not isinstance(source, dict):
        raise ValueError("image block requires a source dict")
    source_type = source.get("type")
    if source_type == "base64":
        media_type = source.get("media_type")
        data = source.get("data")
        if not isinstance(media_type, str) or not media_type:
            raise ValueError("base64 image source requires a non-empty media_type")
        if not isinstance(data, str):
            raise ValueError("base64 image source requires string data")
        url = f"data:{media_type};base64,{data}"
    elif source_type == "url":
        raw_url = source.get("url")
        if not isinstance(raw_url, str) or not raw_url:
            raise ValueError("url image source requires a non-empty url")
        url = raw_url
    else:
        raise ValueError(f"unsupported image source type: {source_type!r}")
    return {"type": "image_url", "image_url": {"url": url}}


def _tool_result_content_to_text(raw_content: Any) -> str:
    if raw_content is None:
        return ""
    if isinstance(raw_content, str):
        return raw_content
    if isinstance(raw_content, list):
        chunks: list[str] = []
        for item in raw_content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                chunks.append(item["text"])
            elif isinstance(item, str):
                chunks.append(item)
            else:
                chunks.append(json.dumps(item, ensure_ascii=False))
        return "\n".join(chunks)
    return json.dumps(raw_content, ensure_ascii=False)


def _collapse_content_parts(parts: list[dict[str, Any]]) -> str | list[dict[str, Any]]:
    if not parts:
        return ""
    if all(part.get("type") == "text" for part in parts):
        return "\n".join(str(part.get("text", "")) for part in parts)
    return parts


def _translate_message_blocks(role: str, blocks: list[Any]) -> list[dict[str, Any]]:
    content_parts: list[dict[str, Any]] = []
    tool_calls: list[dict[str, Any]] = []
    tool_results: list[dict[str, Any]] = []

    for block in blocks:
        if isinstance(block, str):
            content_parts.append({"type": "text", "text": block})
            continue
        if not isinstance(block, dict):
            raise ValueError("message content blocks must be strings or dicts")
        block_type = block.get("type")
        if block_type == "text":
            text = block.get("text")
            if not isinstance(text, str):
                raise ValueError("text block requires string text")
            content_parts.append({"type": "text", "text": text})
        elif block_type == "image":
            content_parts.append(_image_block_to_openai(block))
        elif block_type == "tool_use":
            name = block.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("tool_use block requires a non-empty name")
            raw_id = block.get("id")
            call_id = raw_id if isinstance(raw_id, str) and raw_id else f"call_{uuid.uuid4().hex[:12]}"
            tool_input = block.get("input", {})
            args_str = tool_input if isinstance(tool_input, str) else json.dumps(tool_input, ensure_ascii=False)
            tool_calls.append(
                {
                    "id": call_id,
                    "type": "function",
                    "function": {"name": name, "arguments": args_str},
                }
            )
        elif block_type == "tool_result":
            tool_use_id = block.get("tool_use_id")
            if not isinstance(tool_use_id, str) or not tool_use_id:
                raise ValueError("tool_result block requires a non-empty tool_use_id")
            tool_results.append(
                {
                    "role": "tool",
                    "tool_call_id": tool_use_id,
                    "content": _tool_result_content_to_text(block.get("content")),
                }
            )
        elif block_type in ("thinking", "redacted_thinking"):
            continue
        else:
            raise ValueError(f"unsupported content block type: {block_type!r}")

    out: list[dict[str, Any]] = []
    if tool_results:
        out.extend(tool_results)
        if content_parts:
            out.append({"role": role, "content": _collapse_content_parts(content_parts)})
        return out

    if tool_calls:
        collapsed = _collapse_content_parts(content_parts)
        msg_content: Any = None if collapsed == "" else collapsed
        out.append({"role": role, "content": msg_content, "tool_calls": tool_calls})
        return out

    out.append({"role": role, "content": _collapse_content_parts(content_parts)})
    return out


def _thinking_to_reasoning_effort(thinking: Any) -> str | None:
    if not isinstance(thinking, dict):
        raise ValueError("thinking must be a dict")
    thinking_type = thinking.get("type")
    if thinking_type == "disabled":
        return None
    if thinking_type != "enabled":
        return None
    budget = thinking.get("budget_tokens")
    if budget is None:
        return "medium"
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 0:
        raise ValueError("thinking.budget_tokens must be a non-negative integer")
    if budget <= _THINKING_LOW_MAX_TOKENS:
        return "low"
    if budget <= _THINKING_MEDIUM_MAX_TOKENS:
        return "medium"
    return "high"


def _translate_tools(raw_tools: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_tools, list):
        raise ValueError("tools must be a list")
    translated: list[dict[str, Any]] = []
    for tool in raw_tools:
        if not isinstance(tool, dict):
            raise ValueError("each tool must be a dict")
        name = tool.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tool requires a non-empty name")
        fn_def: dict[str, Any] = {"name": name}
        description = tool.get("description")
        if isinstance(description, str):
            fn_def["description"] = description
        if "input_schema" in tool and tool["input_schema"] is not None:
            fn_def["parameters"] = tool["input_schema"]
        translated.append({"type": "function", "function": fn_def})
    return translated


def _translate_tool_choice(raw_choice: Any) -> str | dict[str, Any]:
    if isinstance(raw_choice, str):
        if raw_choice == "any":
            return "required"
        if raw_choice in ("auto", "none"):
            return raw_choice
        raise ValueError(f"unsupported tool_choice value: {raw_choice!r}")
    if isinstance(raw_choice, dict):
        choice_type = raw_choice.get("type")
        if choice_type == "auto":
            return "auto"
        if choice_type == "any":
            return "required"
        if choice_type == "none":
            return "none"
        if choice_type == "tool":
            name = raw_choice.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("tool_choice of type 'tool' requires a non-empty name")
            return {"type": "function", "function": {"name": name}}
        raise ValueError(f"unsupported tool_choice type: {choice_type!r}")
    raise ValueError("tool_choice must be a string or dict")


def anthropic_to_chat_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate an Anthropic Messages request payload to OpenAI Chat Completions format."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must be a non-empty string")

    raw_messages = payload.get("messages")
    if not isinstance(raw_messages, list):
        raise ValueError("messages must be a list")

    chat_messages: list[dict[str, Any]] = []
    if "system" in payload and payload["system"] is not None:
        system_text = _extract_system_text(payload["system"])
        if system_text:
            chat_messages.append({"role": "system", "content": system_text})

    for msg in raw_messages:
        if not isinstance(msg, dict):
            raise ValueError("each message must be a dict")
        role = msg.get("role")
        if role not in ("user", "assistant", "system"):
            raise ValueError(f"invalid message role: {role!r}")
        content = msg.get("content")
        if content is None:
            chat_messages.append({"role": role, "content": ""})
        elif isinstance(content, str):
            chat_messages.append({"role": role, "content": content})
        elif isinstance(content, list):
            chat_messages.extend(_translate_message_blocks(role, content))
        else:
            raise ValueError(f"unsupported content type for role {role!r}")

    out: dict[str, Any] = {"model": model.strip(), "messages": chat_messages}

    if "max_tokens" in payload and payload["max_tokens"] is not None:
        max_tokens = payload["max_tokens"]
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ValueError("max_tokens must be a positive integer")
        out["max_tokens"] = max_tokens

    if "stop_sequences" in payload and payload["stop_sequences"] is not None:
        stop_sequences = payload["stop_sequences"]
        if isinstance(stop_sequences, str):
            out["stop"] = [stop_sequences]
        elif isinstance(stop_sequences, list) and all(isinstance(s, str) for s in stop_sequences):
            out["stop"] = list(stop_sequences)
        else:
            raise ValueError("stop_sequences must be a string or list of strings")

    for scalar_key in ("temperature", "top_p"):
        if scalar_key in payload and payload[scalar_key] is not None:
            val = payload[scalar_key]
            if isinstance(val, bool) or not isinstance(val, (int, float)):
                raise ValueError(f"{scalar_key} must be a number")
            out[scalar_key] = val

    if "stream" in payload and payload["stream"] is not None:
        if not isinstance(payload["stream"], bool):
            raise ValueError("stream must be a boolean")
        out["stream"] = payload["stream"]

    if "thinking" in payload and payload["thinking"] is not None:
        thinking_obj = payload["thinking"]
        effort = _thinking_to_reasoning_effort(thinking_obj)
        if effort is not None:
            out["reasoning_effort"] = effort
        if (
            isinstance(thinking_obj, dict)
            and thinking_obj.get("type") == "enabled"
            and thinking_obj.get("budget_tokens") is not None
        ):
            out["thinking"] = {
                "type": "enabled",
                "budget_tokens": thinking_obj["budget_tokens"],
            }

    if "tools" in payload and payload["tools"] is not None:
        out["tools"] = _translate_tools(payload["tools"])

    if "tool_choice" in payload and payload["tool_choice"] is not None:
        out["tool_choice"] = _translate_tool_choice(payload["tool_choice"])

    return out


def _map_stop_reason(finish_reason: Any, *, has_tool_calls: bool) -> str | None:
    if isinstance(finish_reason, str) and finish_reason:
        mapped = _STOP_REASON_MAP.get(finish_reason)
        if mapped is not None:
            return mapped
        return "tool_use" if has_tool_calls else None
    if has_tool_calls:
        return "tool_use"
    return None


def _parse_tool_arguments(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str) and raw_args.strip():
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {}
    return {}


def chat_to_anthropic_response(chat_resp: dict[str, Any], requested_model: str) -> dict[str, Any]:
    """Convert an OpenAI Chat Completions response dict into an Anthropic Message dict."""
    if not isinstance(chat_resp, dict):
        raise ValueError("chat_resp must be a dict")

    choices = chat_resp.get("choices")
    first_choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    raw_message = first_choice.get("message")
    message: dict[str, Any] = raw_message if isinstance(raw_message, dict) else {}

    content: list[dict[str, Any]] = []
    reasoning_text = _extract_reasoning_text(message)
    if reasoning_text is not None:
        content.append({"type": "thinking", "thinking": reasoning_text})

    raw_content = message.get("content")
    if isinstance(raw_content, str) and raw_content != "":
        content.append({"type": "text", "text": raw_content})
    elif isinstance(raw_content, list):
        text_parts = [
            item["text"]
            for item in raw_content
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str)
        ]
        joined = "".join(text_parts)
        if joined:
            content.append({"type": "text", "text": joined})

    raw_tool_calls = message.get("tool_calls")
    has_tool_calls = False
    if isinstance(raw_tool_calls, list):
        for tc in raw_tool_calls:
            if not isinstance(tc, dict):
                continue
            has_tool_calls = True
            raw_fn = tc.get("function")
            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
            tc_id = tc.get("id")
            block_id = tc_id if isinstance(tc_id, str) and tc_id else f"toolu_{uuid.uuid4().hex[:24]}"
            name = fn.get("name") if isinstance(fn.get("name"), str) else ""
            content.append(
                {
                    "type": "tool_use",
                    "id": block_id,
                    "name": name,
                    "input": _parse_tool_arguments(fn.get("arguments")),
                }
            )

    raw_usage = chat_resp.get("usage")
    usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
    input_tokens, output_tokens, cache_read, cache_creation = _extract_usage_fields(usage)
    usage_out: dict[str, int] = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
    }
    if cache_read > 0:
        usage_out["cache_read_input_tokens"] = cache_read
    if cache_creation > 0:
        usage_out["cache_creation_input_tokens"] = cache_creation

    model = requested_model or (chat_resp.get("model") if isinstance(chat_resp.get("model"), str) else "")

    return {
        "id": _normalize_message_id(chat_resp.get("id")),
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": _map_stop_reason(first_choice.get("finish_reason"), has_tool_calls=has_tool_calls),
        "stop_sequence": None,
        "usage": usage_out,
    }


class ChatToAnthropicStreamTranslator:
    """Incremental translator from OpenAI Chat Completions SSE bytes to Anthropic Messages SSE events."""

    def __init__(self, requested_model: str, *, message_id: str | None = None) -> None:
        self._requested_model = requested_model
        self._message_id: str | None = _normalize_message_id(message_id) if message_id else None
        self._decoder = codecs.getincrementaldecoder("utf-8-sig")("replace")
        self._byte_buf = bytearray()
        self._data_lines: list[str] = []
        self._started = False
        self._finished = False
        self._next_block_index = 0
        self._active_block_index: int | None = None
        self._active_block_kind: str | None = None
        self._active_tool_index: int | None = None
        self._emitted_tool_use = False
        self._finish_reason: str | None = None
        self._input_tokens = 0
        self._output_tokens = 0
        self._cache_read_tokens = 0
        self._cache_creation_tokens = 0
        self._sent_input_tokens_in_start = False

    def feed_sse_bytes(self, chunk: bytes) -> list[bytes]:
        """Feed raw upstream OpenAI SSE bytes and return translated Anthropic SSE event bytes."""
        if not chunk:
            return []
        self._byte_buf.extend(chunk)
        events: list[bytes] = []
        self._drain_lines(eof=False, out=events)
        return events

    def finish(self) -> list[bytes]:
        """Flush any buffered SSE bytes and emit closing Anthropic stream events if not yet sent."""
        events: list[bytes] = []
        self._drain_lines(eof=True, out=events)
        if self._byte_buf:
            line = self._decoder.decode(bytes(self._byte_buf), final=True)
            self._byte_buf.clear()
            self._handle_line(line, out=events)
        else:
            tail = self._decoder.decode(b"", final=True)
            if tail:
                self._handle_line(tail, out=events)
        self._flush_event(out=events)
        self._finalize(out=events)
        return events

    def _drain_lines(self, *, eof: bool, out: list[bytes]) -> None:
        pos = 0
        buf = self._byte_buf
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
                raise ValueError("Upstream SSE line exceeded 1 MiB limit")

            raw_line = bytes(buf[pos:line_end])
            pos = next_pos
            decoded = self._decoder.decode(raw_line, final=False)
            self._handle_line(decoded, out=out)

        if pos > 0:
            del buf[:pos]
        if len(buf) > MAX_SSE_LINE_BYTES:
            raise ValueError("Upstream SSE line exceeded 1 MiB limit")

    def _handle_line(self, line: str, *, out: list[bytes]) -> None:
        if line == "":
            self._flush_event(out=out)
            return
        if line.startswith(":"):
            return
        if ":" in line:
            field_name, raw_val = line.split(":", 1)
            value = raw_val[1:] if raw_val.startswith(" ") else raw_val
        else:
            field_name, value = line, ""

        if field_name != "data":
            return

        if value.strip() == "[DONE]":
            self._flush_event(out=out)
            self._finalize(out=out)
            return

        if self._data_lines:
            is_complete, raw_data, parsed = self._try_parse_data()
            if is_complete:
                self._flush_event(out=out, raw_data=raw_data, preparsed=parsed)
        self._data_lines.append(value)

    def _try_parse_data(self) -> tuple[bool, str, Any]:
        raw_data = (
            self._data_lines[0].strip()
            if len(self._data_lines) == 1
            else "\n".join(self._data_lines).strip()
        )
        if not raw_data:
            return False, raw_data, _UNSET
        if (raw_data[0] == "{" and raw_data[-1] != "}") or (raw_data[0] == "[" and raw_data[-1] != "]"):
            return False, raw_data, _UNSET
        try:
            return True, raw_data, json.loads(raw_data)
        except json.JSONDecodeError:
            return False, raw_data, _UNSET

    def _flush_event(
        self,
        *,
        out: list[bytes],
        raw_data: str | None = None,
        preparsed: Any = _UNSET,
    ) -> None:
        if not self._data_lines:
            return
        data_str = (
            raw_data
            if raw_data is not None
            else (self._data_lines[0].strip() if len(self._data_lines) == 1 else "\n".join(self._data_lines).strip())
        )
        self._data_lines.clear()

        if not data_str:
            return
        if data_str == "[DONE]":
            self._finalize(out=out)
            return

        if preparsed is _UNSET:
            try:
                event = json.loads(data_str)
            except json.JSONDecodeError:
                return
        else:
            event = preparsed

        if isinstance(event, dict):
            self._process_chunk(event, out=out)

    def _ensure_started(self, out: list[bytes], raw_id: Any = None) -> None:
        if self._started:
            return
        self._started = True
        self._sent_input_tokens_in_start = self._input_tokens > 0
        if self._message_id is None:
            self._message_id = _normalize_message_id(raw_id)
        start_usage: dict[str, int] = {
            "input_tokens": self._input_tokens,
            "output_tokens": self._output_tokens,
        }
        if self._cache_read_tokens > 0:
            start_usage["cache_read_input_tokens"] = self._cache_read_tokens
        if self._cache_creation_tokens > 0:
            start_usage["cache_creation_input_tokens"] = self._cache_creation_tokens
        out.append(
            _format_sse_event(
                "message_start",
                {
                    "type": "message_start",
                    "message": {
                        "id": self._message_id,
                        "type": "message",
                        "role": "assistant",
                        "model": self._requested_model,
                        "content": [],
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": start_usage,
                    },
                },
            )
        )

    def _close_active_block(self, out: list[bytes]) -> None:
        if self._active_block_index is None:
            return
        out.append(
            _format_sse_event(
                "content_block_stop",
                {
                    "type": "content_block_stop",
                    "index": self._active_block_index,
                },
            )
        )
        self._active_block_index = None
        self._active_block_kind = None
        self._active_tool_index = None

    def _open_block(self, kind: str, content_block: dict[str, Any], out: list[bytes], *, tool_index: int | None = None) -> int:
        self._close_active_block(out)
        idx = self._next_block_index
        self._next_block_index += 1
        self._active_block_index = idx
        self._active_block_kind = kind
        self._active_tool_index = tool_index
        out.append(
            _format_sse_event(
                "content_block_start",
                {
                    "type": "content_block_start",
                    "index": idx,
                    "content_block": content_block,
                },
            )
        )
        return idx

    def _process_chunk(self, chunk: dict[str, Any], *, out: list[bytes]) -> None:
        if self._finished:
            return
        if chunk.get("error") is not None:
            self._finish_reason = "error"
        usage = chunk.get("usage")
        if isinstance(usage, dict):
            prompt_tok, comp_tok, cache_read, cache_creation = _extract_usage_fields(usage)
            if prompt_tok > 0:
                self._input_tokens = prompt_tok
            if comp_tok > 0:
                self._output_tokens = comp_tok
            if cache_read > 0:
                self._cache_read_tokens = max(self._cache_read_tokens, cache_read)
            if cache_creation > 0:
                self._cache_creation_tokens = max(self._cache_creation_tokens, cache_creation)

        self._ensure_started(out, raw_id=chunk.get("id"))

        choices = chunk.get("choices")
        if not isinstance(choices, list):
            return
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            delta = choice.get("delta")
            if isinstance(delta, dict):
                reasoning_piece = _extract_reasoning_text(delta)
                if reasoning_piece is not None:
                    if self._active_block_kind != "thinking" or self._active_block_index is None:
                        idx = self._open_block("thinking", {"type": "thinking", "thinking": ""}, out)
                    else:
                        idx = self._active_block_index
                    out.append(
                        _format_sse_event(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": idx,
                                "delta": {"type": "thinking_delta", "thinking": reasoning_piece},
                            },
                        )
                    )

                text_piece = delta.get("content")
                if isinstance(text_piece, str) and text_piece != "":
                    if self._active_block_kind != "text" or self._active_block_index is None:
                        idx = self._open_block("text", {"type": "text", "text": ""}, out)
                    else:
                        idx = self._active_block_index
                    out.append(
                        _format_sse_event(
                            "content_block_delta",
                            {
                                "type": "content_block_delta",
                                "index": idx,
                                "delta": {"type": "text_delta", "text": text_piece},
                            },
                        )
                    )

                tool_calls = delta.get("tool_calls")
                if isinstance(tool_calls, list):
                    for tc in tool_calls:
                        if not isinstance(tc, dict):
                            continue
                        raw_idx = tc.get("index")
                        tool_idx = raw_idx if isinstance(raw_idx, int) and not isinstance(raw_idx, bool) else 0
                        raw_fn = tc.get("function")
                        fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
                        if (
                            self._active_block_kind != "tool_use"
                            or self._active_tool_index != tool_idx
                            or self._active_block_index is None
                        ):
                            tc_id = tc.get("id")
                            block_id = tc_id if isinstance(tc_id, str) and tc_id else f"toolu_{uuid.uuid4().hex[:24]}"
                            tc_name = fn.get("name")
                            name = tc_name if isinstance(tc_name, str) else ""
                            self._emitted_tool_use = True
                            idx = self._open_block(
                                "tool_use",
                                {"type": "tool_use", "id": block_id, "name": name, "input": {}},
                                out,
                                tool_index=tool_idx,
                            )
                        else:
                            idx = self._active_block_index
                        partial_args = fn.get("arguments")
                        if isinstance(partial_args, str) and partial_args != "":
                            out.append(
                                _format_sse_event(
                                    "content_block_delta",
                                    {
                                        "type": "content_block_delta",
                                        "index": idx,
                                        "delta": {"type": "input_json_delta", "partial_json": partial_args},
                                    },
                                )
                            )

            finish_reason = choice.get("finish_reason")
            if isinstance(finish_reason, str) and finish_reason:
                self._finish_reason = finish_reason

    def _finalize(self, *, out: list[bytes]) -> None:
        if self._finished:
            return
        self._finished = True
        self._ensure_started(out)
        self._close_active_block(out)
        stop_reason = _map_stop_reason(self._finish_reason, has_tool_calls=self._emitted_tool_use)
        delta_usage: dict[str, int] = {
            "output_tokens": self._output_tokens,
        }
        # Rationale: Avoid overwriting message_start input_tokens with 0 or repeating
        # it on message_delta when already emitted in message_start.
        if self._input_tokens > 0 and not self._sent_input_tokens_in_start:
            delta_usage["input_tokens"] = self._input_tokens
        if self._cache_read_tokens > 0:
            delta_usage["cache_read_input_tokens"] = self._cache_read_tokens
        if self._cache_creation_tokens > 0:
            delta_usage["cache_creation_input_tokens"] = self._cache_creation_tokens
        out.append(
            _format_sse_event(
                "message_delta",
                {
                    "type": "message_delta",
                    "delta": {
                        "stop_reason": stop_reason,
                        "stop_sequence": None,
                    },
                    "usage": delta_usage,
                },
            )
        )
        out.append(_format_sse_event("message_stop", {"type": "message_stop"}))
