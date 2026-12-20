"""OpenAI Responses API <-> OpenAI Chat Completions protocol translation."""

from __future__ import annotations

import codecs
import json
import time
import uuid
from typing import Any

from minusgateway.sse import MAX_SSE_LINE_BYTES

_UNSET = object()


def _safe_nonneg_int(val: Any) -> int:
    if val is None or isinstance(val, bool):
        return 0
    try:
        result = int(val)
        return result if result >= 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _normalize_response_id(raw_id: Any) -> str:
    if isinstance(raw_id, str) and raw_id:
        if raw_id.startswith("resp_"):
            return raw_id
        if raw_id.startswith("chatcmpl-"):
            return f"resp_{raw_id.removeprefix('chatcmpl-')}"
        return f"resp_{raw_id}"
    return f"resp_{uuid.uuid4().hex[:24]}"


def _extract_reasoning_text(obj: dict[str, Any]) -> str | None:
    for field_name in ("reasoning_content", "reasoning"):
        val = obj.get(field_name)
        if isinstance(val, str) and val != "":
            return val
    return None


_FAILED_FINISH_REASONS = frozenset({"error", "abort", "client_disconnected"})


def _extract_usage_details(usage: dict[str, Any]) -> tuple[int, int]:
    """Return (cached_tokens, reasoning_tokens) from Chat or Responses usage dicts."""
    prompt_details = usage.get("prompt_tokens_details")
    input_details = usage.get("input_tokens_details")
    if isinstance(prompt_details, dict) and prompt_details.get("cached_tokens") is not None:
        cached = _safe_nonneg_int(prompt_details.get("cached_tokens"))
    elif isinstance(input_details, dict) and input_details.get("cached_tokens") is not None:
        cached = _safe_nonneg_int(input_details.get("cached_tokens"))
    else:
        cached = _safe_nonneg_int(usage.get("cache_read_input_tokens"))

    comp_details = usage.get("completion_tokens_details")
    output_details = usage.get("output_tokens_details")
    if isinstance(comp_details, dict) and comp_details.get("reasoning_tokens") is not None:
        reasoning = _safe_nonneg_int(comp_details.get("reasoning_tokens"))
    elif isinstance(output_details, dict) and output_details.get("reasoning_tokens") is not None:
        reasoning = _safe_nonneg_int(output_details.get("reasoning_tokens"))
    else:
        reasoning = 0
    return cached, reasoning


def _build_responses_usage(
    *,
    input_tokens: int,
    output_tokens: int,
    total_tokens: int,
    cached_tokens: int,
    reasoning_tokens: int,
) -> dict[str, Any]:
    usage_out: dict[str, Any] = {
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
    }
    if cached_tokens > 0:
        usage_out["input_tokens_details"] = {"cached_tokens": cached_tokens}
    if reasoning_tokens > 0:
        usage_out["output_tokens_details"] = {"reasoning_tokens": reasoning_tokens}
    return usage_out


def _resolve_responses_status(
    finish_reason: str | None,
    *,
    default_missing: str,
) -> tuple[str, str, dict[str, str] | None]:
    """Return (sse_event_name, status, incomplete_details) for a Chat finish_reason."""
    if finish_reason in _FAILED_FINISH_REASONS:
        return "response.failed", "failed", None
    if finish_reason == "length":
        return "response.completed", "incomplete", {"reason": "max_output_tokens"}
    if finish_reason == "content_filter":
        return "response.completed", "incomplete", {"reason": "content_filter"}
    if finish_reason in ("stop", "tool_calls", "function_call"):
        return "response.completed", "completed", None
    return "response.completed", default_missing, None


def _format_sse_event(event_name: str, payload: dict[str, Any]) -> bytes:
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"event: {event_name}\ndata: {encoded}\n\n".encode("utf-8")


def _image_part_to_openai(part: dict[str, Any]) -> dict[str, Any]:
    raw_url = part.get("image_url")
    if isinstance(raw_url, str) and raw_url:
        image_obj: dict[str, Any] = {"url": raw_url}
        detail = part.get("detail")
        if isinstance(detail, str) and detail:
            image_obj["detail"] = detail
        return {"type": "image_url", "image_url": image_obj}
    if isinstance(raw_url, dict) and isinstance(raw_url.get("url"), str) and raw_url["url"]:
        return {"type": "image_url", "image_url": dict(raw_url)}
    raise ValueError("input_image requires a non-empty image_url")


def _collapse_content_parts(parts: list[dict[str, Any]]) -> str | list[dict[str, Any]]:
    if not parts:
        return ""
    if all(part.get("type") == "text" for part in parts):
        return "\n".join(str(part.get("text", "")) for part in parts)
    return parts


def _translate_message_content(content: Any) -> str | list[dict[str, Any]]:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        raise ValueError("message content must be a string or list")

    parts: list[dict[str, Any]] = []
    for part in content:
        if isinstance(part, str):
            parts.append({"type": "text", "text": part})
            continue
        if not isinstance(part, dict):
            raise ValueError("message content parts must be strings or dicts")
        part_type = part.get("type")
        if part_type in ("input_text", "output_text", "text"):
            text = part.get("text")
            if not isinstance(text, str):
                raise ValueError(f"{part_type} part requires string text")
            parts.append({"type": "text", "text": text})
        elif part_type == "input_image":
            parts.append(_image_part_to_openai(part))
        elif part_type == "refusal":
            refusal = part.get("refusal")
            if not isinstance(refusal, str):
                raise ValueError("refusal part requires string refusal")
            parts.append({"type": "text", "text": refusal})
        else:
            raise ValueError(f"unsupported Responses content part type: {part_type!r}")
    return _collapse_content_parts(parts)


def _translate_input_items(raw_input: list[Any], messages: list[dict[str, Any]]) -> None:
    for item in raw_input:
        if isinstance(item, str):
            messages.append({"role": "user", "content": item})
            continue
        if not isinstance(item, dict):
            raise ValueError("input list items must be strings or dicts")

        item_type = item.get("type")
        if item_type == "message" or (item_type is None and "role" in item):
            role = item.get("role", "user")
            if role not in ("system", "developer", "user", "assistant", "tool"):
                raise ValueError(f"invalid message role: {role!r}")
            mapped_role = "system" if role == "developer" else role
            messages.append({"role": mapped_role, "content": _translate_message_content(item.get("content"))})
        elif item_type == "input_text":
            text = item.get("text")
            if not isinstance(text, str):
                raise ValueError("input_text item requires string text")
            messages.append({"role": "user", "content": text})
        elif item_type == "input_image":
            messages.append({"role": "user", "content": [_image_part_to_openai(item)]})
        elif item_type == "function_call":
            name = item.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("function_call item requires a non-empty name")
            raw_call_id = item.get("call_id") or item.get("id")
            call_id = raw_call_id if isinstance(raw_call_id, str) and raw_call_id else f"call_{uuid.uuid4().hex[:12]}"
            raw_args = item.get("arguments", "{}")
            args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, ensure_ascii=False)
            tool_call = {
                "id": call_id,
                "type": "function",
                "function": {"name": name, "arguments": args_str},
            }
            if messages and messages[-1].get("role") == "assistant":
                existing = messages[-1].get("tool_calls")
                if isinstance(existing, list):
                    existing.append(tool_call)
                else:
                    messages[-1]["tool_calls"] = [tool_call]
            else:
                messages.append({"role": "assistant", "content": None, "tool_calls": [tool_call]})
        elif item_type == "function_call_output":
            output_call_id = item.get("call_id")
            if not isinstance(output_call_id, str) or not output_call_id:
                raise ValueError("function_call_output item requires a non-empty call_id")
            raw_output = item.get("output")
            output_str = (
                ""
                if raw_output is None
                else (raw_output if isinstance(raw_output, str) else json.dumps(raw_output, ensure_ascii=False))
            )
            messages.append({"role": "tool", "tool_call_id": output_call_id, "content": output_str})
        elif item_type == "reasoning":
            continue
        else:
            raise ValueError(f"unsupported Responses input item type: {item_type!r}")


def _translate_tools(raw_tools: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_tools, list):
        raise ValueError("tools must be a list")
    translated: list[dict[str, Any]] = []
    for tool in raw_tools:
        if not isinstance(tool, dict):
            raise ValueError("each tool must be a dict")
        tool_type = tool.get("type")
        if tool_type != "function":
            raise ValueError(f"unsupported tool type: {tool_type!r}")
        nested = tool.get("function")
        if isinstance(nested, dict):
            name = nested.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("function tool requires a non-empty name")
            translated.append({"type": "function", "function": dict(nested)})
            continue
        name = tool.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("function tool requires a non-empty name")
        fn_def: dict[str, Any] = {"name": name}
        if isinstance(tool.get("description"), str):
            fn_def["description"] = tool["description"]
        if "parameters" in tool and tool["parameters"] is not None:
            fn_def["parameters"] = tool["parameters"]
        if isinstance(tool.get("strict"), bool):
            fn_def["strict"] = tool["strict"]
        translated.append({"type": "function", "function": fn_def})
    return translated


def _translate_tool_choice(raw_choice: Any) -> str | dict[str, Any]:
    if isinstance(raw_choice, str):
        if raw_choice in ("auto", "none", "required"):
            return raw_choice
        raise ValueError(f"unsupported tool_choice value: {raw_choice!r}")
    if isinstance(raw_choice, dict):
        choice_type = raw_choice.get("type")
        if choice_type in ("auto", "none", "required"):
            return str(choice_type)
        if choice_type == "function":
            nested = raw_choice.get("function")
            if isinstance(raw_choice.get("name"), str) and raw_choice["name"].strip():
                return {"type": "function", "function": {"name": raw_choice["name"]}}
            if isinstance(nested, dict) and isinstance(nested.get("name"), str) and nested["name"].strip():
                return {"type": "function", "function": {"name": nested["name"]}}
            raise ValueError("function tool_choice requires a non-empty name")
        raise ValueError(f"unsupported tool_choice type: {choice_type!r}")
    raise ValueError("tool_choice must be a string or dict")


def responses_to_chat_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate an OpenAI Responses API request payload to OpenAI Chat Completions format."""
    if not isinstance(payload, dict):
        raise ValueError("payload must be a dict")

    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        raise ValueError("model must be a non-empty string")

    messages: list[dict[str, Any]] = []
    if "instructions" in payload and payload["instructions"] is not None:
        instructions = payload["instructions"]
        if not isinstance(instructions, str):
            raise ValueError("instructions must be a string")
        if instructions:
            messages.append({"role": "system", "content": instructions})

    if "input" in payload and payload["input"] is not None:
        raw_input = payload["input"]
        if isinstance(raw_input, str):
            messages.append({"role": "user", "content": raw_input})
        elif isinstance(raw_input, list):
            _translate_input_items(raw_input, messages)
        else:
            raise ValueError("input must be a string or list")

    out: dict[str, Any] = {"model": model.strip(), "messages": messages}

    if "max_output_tokens" in payload and payload["max_output_tokens"] is not None:
        max_tokens = payload["max_output_tokens"]
        if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
            raise ValueError("max_output_tokens must be a positive integer")
        out["max_tokens"] = max_tokens

    if "reasoning" in payload and payload["reasoning"] is not None:
        reasoning = payload["reasoning"]
        if not isinstance(reasoning, dict):
            raise ValueError("reasoning must be a dict")
        effort = reasoning.get("effort")
        if effort is not None:
            if not isinstance(effort, str) or not effort.strip():
                raise ValueError("reasoning.effort must be a non-empty string")
            out["reasoning_effort"] = effort.strip()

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

    if "tools" in payload and payload["tools"] is not None:
        out["tools"] = _translate_tools(payload["tools"])

    if "tool_choice" in payload and payload["tool_choice"] is not None:
        out["tool_choice"] = _translate_tool_choice(payload["tool_choice"])

    return out


def chat_to_responses_response(chat_resp: dict[str, Any], requested_model: str) -> dict[str, Any]:
    """Convert an OpenAI Chat Completions response dict into an OpenAI Responses object."""
    if not isinstance(chat_resp, dict):
        raise ValueError("chat_resp must be a dict")

    choices = chat_resp.get("choices")
    first_choice = choices[0] if isinstance(choices, list) and choices and isinstance(choices[0], dict) else {}
    raw_message = first_choice.get("message")
    message: dict[str, Any] = raw_message if isinstance(raw_message, dict) else {}

    output: list[dict[str, Any]] = []
    reasoning_text = _extract_reasoning_text(message)
    if reasoning_text is not None:
        output.append(
            {
                "id": f"rs_{uuid.uuid4().hex[:24]}",
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": reasoning_text}],
            }
        )

    raw_content = message.get("content")
    text_content = ""
    if isinstance(raw_content, str):
        text_content = raw_content
    elif isinstance(raw_content, list):
        text_content = "".join(
            item["text"]
            for item in raw_content
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str)
        )
    if text_content != "":
        output.append(
            {
                "id": f"msg_{uuid.uuid4().hex[:24]}",
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": text_content,
                        "annotations": [],
                    }
                ],
            }
        )

    raw_tool_calls = message.get("tool_calls")
    if isinstance(raw_tool_calls, list):
        for tc in raw_tool_calls:
            if not isinstance(tc, dict):
                continue
            raw_fn = tc.get("function")
            fn: dict[str, Any] = raw_fn if isinstance(raw_fn, dict) else {}
            raw_call_id = tc.get("id")
            call_id = raw_call_id if isinstance(raw_call_id, str) and raw_call_id else f"call_{uuid.uuid4().hex[:24]}"
            name = fn.get("name") if isinstance(fn.get("name"), str) else ""
            raw_args = fn.get("arguments")
            args_str = (
                raw_args
                if isinstance(raw_args, str)
                else json.dumps(raw_args if raw_args is not None else {}, ensure_ascii=False)
            )
            output.append(
                {
                    "id": f"fc_{uuid.uuid4().hex[:24]}",
                    "type": "function_call",
                    "status": "completed",
                    "call_id": call_id,
                    "name": name,
                    "arguments": args_str,
                }
            )

    raw_usage = chat_resp.get("usage")
    usage: dict[str, Any] = raw_usage if isinstance(raw_usage, dict) else {}
    input_tokens = _safe_nonneg_int(
        usage.get("prompt_tokens") if usage.get("prompt_tokens") is not None else usage.get("input_tokens")
    )
    output_tokens = _safe_nonneg_int(
        usage.get("completion_tokens") if usage.get("completion_tokens") is not None else usage.get("output_tokens")
    )
    total_tokens = _safe_nonneg_int(usage.get("total_tokens")) or (input_tokens + output_tokens)
    cached_tokens, reasoning_tokens = _extract_usage_details(usage)

    raw_finish = first_choice.get("finish_reason")
    finish_reason = raw_finish if isinstance(raw_finish, str) and raw_finish else None
    _, status, incomplete_details = _resolve_responses_status(
        finish_reason,
        default_missing="completed",
    )

    created_at = _safe_nonneg_int(chat_resp.get("created")) or int(time.time())
    model = requested_model or (chat_resp.get("model") if isinstance(chat_resp.get("model"), str) else "")

    resp_obj: dict[str, Any] = {
        "id": _normalize_response_id(chat_resp.get("id")),
        "object": "response",
        "created_at": created_at,
        "status": status,
        "model": model,
        "output": output,
        "usage": _build_responses_usage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            total_tokens=total_tokens,
            cached_tokens=cached_tokens,
            reasoning_tokens=reasoning_tokens,
        ),
    }
    if incomplete_details is not None:
        resp_obj["incomplete_details"] = incomplete_details
    return resp_obj


class ChatToResponsesStreamTranslator:
    """Incremental translator from OpenAI Chat Completions SSE bytes to OpenAI Responses SSE events."""

    def __init__(self, requested_model: str, *, response_id: str | None = None) -> None:
        self._requested_model = requested_model
        self._response_id: str | None = _normalize_response_id(response_id) if response_id else None
        self._created_at: int = int(time.time())
        self._decoder = codecs.getincrementaldecoder("utf-8-sig")("replace")
        self._byte_buf = bytearray()
        self._data_lines: list[str] = []
        self._seq = 0
        self._started = False
        self._finished = False
        self._next_output_index = 0
        self._active_kind: str | None = None
        self._active_output_index: int | None = None
        self._active_item_id: str | None = None
        self._active_tool_index: int | None = None
        self._active_call_id: str | None = None
        self._active_tool_name: str | None = None
        self._active_chunks: list[str] = []
        self._completed_items: list[dict[str, Any]] = []
        self._finish_reason: str | None = None
        self._input_tokens = 0
        self._output_tokens = 0
        self._total_tokens = 0
        self._cached_tokens = 0
        self._reasoning_tokens = 0

    def feed_sse_bytes(self, chunk: bytes) -> list[bytes]:
        """Feed raw upstream OpenAI SSE bytes and return translated Responses SSE event bytes."""
        if not chunk:
            return []
        self._byte_buf.extend(chunk)
        events: list[bytes] = []
        self._drain_lines(eof=False, out=events)
        return events

    def finish(self) -> list[bytes]:
        """Flush any buffered SSE bytes and emit closing Responses stream events if not yet sent."""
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

    def _next_seq(self) -> int:
        seq = self._seq
        self._seq += 1
        return seq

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

    def _ensure_started(self, out: list[bytes], chunk: dict[str, Any] | None = None) -> None:
        if self._started:
            return
        self._started = True
        if self._response_id is None:
            self._response_id = _normalize_response_id(chunk.get("id") if chunk else None)
        if chunk is not None:
            created = _safe_nonneg_int(chunk.get("created"))
            if created > 0:
                self._created_at = created
        out.append(
            _format_sse_event(
                "response.created",
                {
                    "type": "response.created",
                    "sequence_number": self._next_seq(),
                    "response": {
                        "id": self._response_id,
                        "object": "response",
                        "created_at": self._created_at,
                        "status": "in_progress",
                        "model": self._requested_model,
                        "output": [],
                    },
                },
            )
        )

    def _close_active_item(self, out: list[bytes]) -> None:
        if self._active_kind is None or self._active_output_index is None or self._active_item_id is None:
            return
        accumulated = "".join(self._active_chunks)
        if self._active_kind == "reasoning":
            item: dict[str, Any] = {
                "id": self._active_item_id,
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": accumulated}],
            }
        elif self._active_kind == "message":
            item = {
                "id": self._active_item_id,
                "type": "message",
                "status": "completed",
                "role": "assistant",
                "content": [
                    {
                        "type": "output_text",
                        "text": accumulated,
                        "annotations": [],
                    }
                ],
            }
        else:
            item = {
                "id": self._active_item_id,
                "type": "function_call",
                "status": "completed",
                "call_id": self._active_call_id or "",
                "name": self._active_tool_name or "",
                "arguments": accumulated,
            }

        self._completed_items.append(item)
        out.append(
            _format_sse_event(
                "response.output_item.done",
                {
                    "type": "response.output_item.done",
                    "sequence_number": self._next_seq(),
                    "output_index": self._active_output_index,
                    "item": item,
                },
            )
        )
        self._active_kind = None
        self._active_output_index = None
        self._active_item_id = None
        self._active_tool_index = None
        self._active_call_id = None
        self._active_tool_name = None
        self._active_chunks = []

    def _open_item(
        self,
        kind: str,
        item_id: str,
        item: dict[str, Any],
        out: list[bytes],
        *,
        tool_index: int | None = None,
        call_id: str | None = None,
        tool_name: str | None = None,
    ) -> tuple[int, str]:
        self._close_active_item(out)
        output_index = self._next_output_index
        self._next_output_index += 1
        self._active_kind = kind
        self._active_output_index = output_index
        self._active_item_id = item_id
        self._active_tool_index = tool_index
        self._active_call_id = call_id
        self._active_tool_name = tool_name
        self._active_chunks = []
        out.append(
            _format_sse_event(
                "response.output_item.added",
                {
                    "type": "response.output_item.added",
                    "sequence_number": self._next_seq(),
                    "output_index": output_index,
                    "item": item,
                },
            )
        )
        return output_index, item_id

    def _process_chunk(self, chunk: dict[str, Any], *, out: list[bytes]) -> None:
        if self._finished:
            return
        if chunk.get("error") is not None:
            self._finish_reason = "error"
        usage = chunk.get("usage")
        if isinstance(usage, dict):
            prompt_tok = _safe_nonneg_int(
                usage.get("prompt_tokens") if usage.get("prompt_tokens") is not None else usage.get("input_tokens")
            )
            comp_tok = _safe_nonneg_int(
                usage.get("completion_tokens") if usage.get("completion_tokens") is not None else usage.get("output_tokens")
            )
            total_tok = _safe_nonneg_int(usage.get("total_tokens"))
            cached_tok, reasoning_tok = _extract_usage_details(usage)
            if prompt_tok > 0:
                self._input_tokens = prompt_tok
            if comp_tok > 0:
                self._output_tokens = comp_tok
            if cached_tok > 0:
                self._cached_tokens = max(self._cached_tokens, cached_tok)
            if reasoning_tok > 0:
                self._reasoning_tokens = max(self._reasoning_tokens, reasoning_tok)
            self._total_tokens = max(self._total_tokens, total_tok, self._input_tokens + self._output_tokens)

        self._ensure_started(out, chunk=chunk)

        choices = chunk.get("choices")
        if not isinstance(choices, list):
            return
        for choice in choices:
            if not isinstance(choice, dict):
                continue
            finish_reason = choice.get("finish_reason")
            if isinstance(finish_reason, str) and finish_reason:
                self._finish_reason = finish_reason
            delta = choice.get("delta")
            if not isinstance(delta, dict):
                continue

            reasoning_piece = _extract_reasoning_text(delta)
            if reasoning_piece is not None:
                if (
                    self._active_kind != "reasoning"
                    or self._active_output_index is None
                    or self._active_item_id is None
                ):
                    item_id = f"rs_{uuid.uuid4().hex[:24]}"
                    output_index, item_id = self._open_item(
                        "reasoning",
                        item_id,
                        {"id": item_id, "type": "reasoning", "summary": []},
                        out,
                    )
                else:
                    output_index = self._active_output_index
                    item_id = self._active_item_id
                self._active_chunks.append(reasoning_piece)
                out.append(
                    _format_sse_event(
                        "response.reasoning_summary_text.delta",
                        {
                            "type": "response.reasoning_summary_text.delta",
                            "sequence_number": self._next_seq(),
                            "item_id": item_id,
                            "output_index": output_index,
                            "summary_index": 0,
                            "delta": reasoning_piece,
                        },
                    )
                )

            text_piece = delta.get("content")
            if isinstance(text_piece, str) and text_piece != "":
                if (
                    self._active_kind != "message"
                    or self._active_output_index is None
                    or self._active_item_id is None
                ):
                    item_id = f"msg_{uuid.uuid4().hex[:24]}"
                    output_index, item_id = self._open_item(
                        "message",
                        item_id,
                        {
                            "id": item_id,
                            "type": "message",
                            "status": "in_progress",
                            "role": "assistant",
                            "content": [],
                        },
                        out,
                    )
                else:
                    output_index = self._active_output_index
                    item_id = self._active_item_id
                self._active_chunks.append(text_piece)
                out.append(
                    _format_sse_event(
                        "response.output_text.delta",
                        {
                            "type": "response.output_text.delta",
                            "sequence_number": self._next_seq(),
                            "item_id": item_id,
                            "output_index": output_index,
                            "content_index": 0,
                            "delta": text_piece,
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
                        self._active_kind != "function_call"
                        or self._active_tool_index != tool_idx
                        or self._active_output_index is None
                        or self._active_item_id is None
                    ):
                        raw_call_id = tc.get("id")
                        call_id = (
                            raw_call_id if isinstance(raw_call_id, str) and raw_call_id else f"call_{uuid.uuid4().hex[:24]}"
                        )
                        tc_name = fn.get("name")
                        name = tc_name if isinstance(tc_name, str) else ""
                        item_id = f"fc_{uuid.uuid4().hex[:24]}"
                        output_index, item_id = self._open_item(
                            "function_call",
                            item_id,
                            {
                                "id": item_id,
                                "type": "function_call",
                                "status": "in_progress",
                                "call_id": call_id,
                                "name": name,
                                "arguments": "",
                            },
                            out,
                            tool_index=tool_idx,
                            call_id=call_id,
                            tool_name=name,
                        )
                    else:
                        output_index = self._active_output_index
                        item_id = self._active_item_id
                    partial_args = fn.get("arguments")
                    if isinstance(partial_args, str) and partial_args != "":
                        self._active_chunks.append(partial_args)
                        out.append(
                            _format_sse_event(
                                "response.function_call_arguments.delta",
                                {
                                    "type": "response.function_call_arguments.delta",
                                    "sequence_number": self._next_seq(),
                                    "item_id": item_id,
                                    "output_index": output_index,
                                    "delta": partial_args,
                                },
                            )
                        )

    def _finalize(self, *, out: list[bytes]) -> None:
        if self._finished:
            return
        self._finished = True
        self._ensure_started(out)
        self._close_active_item(out)
        total_tokens = max(self._total_tokens, self._input_tokens + self._output_tokens)
        event_name, status, incomplete_details = _resolve_responses_status(
            self._finish_reason,
            default_missing="incomplete",
        )
        resp_obj: dict[str, Any] = {
            "id": self._response_id,
            "object": "response",
            "created_at": self._created_at,
            "status": status,
            "model": self._requested_model,
            "output": self._completed_items,
            "usage": _build_responses_usage(
                input_tokens=self._input_tokens,
                output_tokens=self._output_tokens,
                total_tokens=total_tokens,
                cached_tokens=self._cached_tokens,
                reasoning_tokens=self._reasoning_tokens,
            ),
        }
        if incomplete_details is not None:
            resp_obj["incomplete_details"] = incomplete_details
        out.append(
            _format_sse_event(
                event_name,
                {
                    "type": event_name,
                    "sequence_number": self._next_seq(),
                    "response": resp_obj,
                },
            )
        )
