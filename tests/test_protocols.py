"""Unit tests for Anthropic Messages and OpenAI Responses protocol translation."""

from __future__ import annotations

import json
from typing import Any

import pytest

from minusgateway.protocols import (
    ChatToAnthropicStreamTranslator,
    ChatToResponsesStreamTranslator,
    anthropic_to_chat_request,
    chat_to_anthropic_response,
    chat_to_responses_response,
    responses_to_chat_request,
)


def _parse_sse_events(chunks: list[bytes]) -> list[tuple[str, dict[str, Any]]]:
    raw = b"".join(chunks).decode("utf-8")
    events: list[tuple[str, dict[str, Any]]] = []
    for block in raw.split("\n\n"):
        if not block.strip():
            continue
        event_name = ""
        data_lines: list[str] = []
        for line in block.split("\n"):
            if line.startswith("event:"):
                event_name = line.split(":", 1)[1].strip()
            elif line.startswith("data:"):
                data_lines.append(line.split(":", 1)[1].lstrip(" "))
        events.append((event_name, json.loads("\n".join(data_lines))))
    return events


def _split_bytes(data: bytes, step: int) -> list[bytes]:
    return [data[i : i + step] for i in range(0, len(data), step)]


def test_anthropic_request_basic_and_scalars() -> None:
    payload = {
        "model": "claude-sonnet-4",
        "system": "Be concise.",
        "messages": [{"role": "user", "content": "Hello"}],
        "max_tokens": 512,
        "stop_sequences": ["STOP", "END"],
        "temperature": 0.25,
        "top_p": 0.9,
        "stream": True,
    }
    chat = anthropic_to_chat_request(payload)
    assert chat == {
        "model": "claude-sonnet-4",
        "messages": [
            {"role": "system", "content": "Be concise."},
            {"role": "user", "content": "Hello"},
        ],
        "max_tokens": 512,
        "stop": ["STOP", "END"],
        "temperature": 0.25,
        "top_p": 0.9,
        "stream": True,
    }


def test_anthropic_request_system_blocks_images_and_tools() -> None:
    payload = {
        "model": "claude-opus-4",
        "system": [
            {"type": "text", "text": "Rule one."},
            {"type": "text", "text": "Rule two."},
        ],
        "messages": [
            {
                "role": "user",
                "content": [
                    {"type": "text", "text": "Compare these."},
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": "image/png",
                            "data": "aW1hZ2U=",
                        },
                    },
                    {
                        "type": "image",
                        "source": {"type": "url", "url": "https://example.com/cat.png"},
                    },
                ],
            },
            {
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "prior thought"},
                    {"type": "redacted_thinking", "data": "opaque"},
                    {"type": "text", "text": "Checking tools."},
                    {
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "get_weather",
                        "input": {"city": "Tokyo"},
                    },
                    {
                        "type": "tool_use",
                        "id": "toolu_2",
                        "name": "get_time",
                        "input": {"tz": "Asia/Tokyo"},
                    },
                ],
            },
            {
                "role": "user",
                "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": "Sunny"},
                    {
                        "type": "tool_result",
                        "tool_use_id": "toolu_2",
                        "content": [{"type": "text", "text": "12:00"}, {"type": "json", "value": 1}],
                    },
                    {"type": "text", "text": "Summarize now."},
                ],
            },
        ],
        "tools": [
            {
                "name": "get_weather",
                "description": "Lookup weather",
                "input_schema": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                    "required": ["city"],
                },
            }
        ],
        "tool_choice": {"type": "tool", "name": "get_weather"},
    }

    chat = anthropic_to_chat_request(payload)
    assert chat["messages"][0] == {"role": "system", "content": "Rule one.\n\nRule two."}
    assert chat["messages"][1] == {
        "role": "user",
        "content": [
            {"type": "text", "text": "Compare these."},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,aW1hZ2U="}},
            {"type": "image_url", "image_url": {"url": "https://example.com/cat.png"}},
        ],
    }
    assert chat["messages"][2] == {
        "role": "assistant",
        "content": "Checking tools.",
        "tool_calls": [
            {
                "id": "toolu_1",
                "type": "function",
                "function": {"name": "get_weather", "arguments": '{"city": "Tokyo"}'},
            },
            {
                "id": "toolu_2",
                "type": "function",
                "function": {"name": "get_time", "arguments": '{"tz": "Asia/Tokyo"}'},
            },
        ],
    }
    assert chat["messages"][3] == {
        "role": "tool",
        "tool_call_id": "toolu_1",
        "content": "Sunny",
    }
    assert chat["messages"][4] == {
        "role": "tool",
        "tool_call_id": "toolu_2",
        "content": '12:00\n{"type": "json", "value": 1}',
    }
    assert chat["messages"][5] == {"role": "user", "content": "Summarize now."}
    assert chat["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "get_weather",
                "description": "Lookup weather",
                "parameters": {
                    "type": "object",
                    "properties": {"city": {"type": "string"}},
                    "required": ["city"],
                },
            },
        }
    ]
    assert chat["tool_choice"] == {"type": "function", "function": {"name": "get_weather"}}


@pytest.mark.parametrize(
    ("thinking", "expected_effort"),
    [
        ({"type": "enabled", "budget_tokens": 1024}, "low"),
        ({"type": "enabled", "budget_tokens": 4096}, "low"),
        ({"type": "enabled", "budget_tokens": 8192}, "medium"),
        ({"type": "enabled", "budget_tokens": 16384}, "medium"),
        ({"type": "enabled", "budget_tokens": 32768}, "high"),
        ({"type": "enabled"}, "medium"),
        ({"type": "disabled"}, None),
    ],
)
def test_anthropic_thinking_budget_mapping(thinking: dict[str, Any], expected_effort: str | None) -> None:
    chat = anthropic_to_chat_request(
        {
            "model": "claude-sonnet-4",
            "messages": [{"role": "user", "content": "Think"}],
            "thinking": thinking,
        }
    )
    assert chat.get("reasoning_effort") == expected_effort


def test_anthropic_tool_choice_variants() -> None:
    base = {"model": "claude-sonnet-4", "messages": [{"role": "user", "content": "Hi"}]}
    assert anthropic_to_chat_request({**base, "tool_choice": {"type": "auto"}})["tool_choice"] == "auto"
    assert anthropic_to_chat_request({**base, "tool_choice": {"type": "any"}})["tool_choice"] == "required"
    assert anthropic_to_chat_request({**base, "tool_choice": {"type": "none"}})["tool_choice"] == "none"
    assert anthropic_to_chat_request({**base, "tool_choice": "any"})["tool_choice"] == "required"


@pytest.mark.parametrize(
    "bad_payload",
    [
        {},
        {"model": "", "messages": []},
        {"model": 123, "messages": []},
        {"model": "m", "messages": "not-a-list"},
        {"model": "m", "messages": [{"role": "invalid", "content": "x"}]},
        {"model": "m", "messages": [{"role": "user", "content": 42}]},
        {"model": "m", "messages": [], "system": 99},
        {"model": "m", "messages": [], "max_tokens": 0},
        {"model": "m", "messages": [], "max_tokens": True},
        {"model": "m", "messages": [], "temperature": True},
        {"model": "m", "messages": [], "thinking": {"type": "enabled", "budget_tokens": -1}},
        {"model": "m", "messages": [], "tool_choice": {"type": "tool"}},
        {
            "model": "m",
            "messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "file"}}]}],
        },
        {
            "model": "m",
            "messages": [{"role": "user", "content": [{"type": "tool_result", "content": "ok"}]}],
        },
        {
            "model": "m",
            "messages": [{"role": "assistant", "content": [{"type": "tool_use", "id": "1", "input": {}}]}],
        },
    ],
)
def test_anthropic_request_validation_errors(bad_payload: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        anthropic_to_chat_request(bad_payload)


def test_chat_to_anthropic_response_reasoning_text_and_tools() -> None:
    chat_resp = {
        "id": "chatcmpl-abc123",
        "model": "upstream-model",
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "reasoning_content": "Need weather data first.",
                    "content": "Calling tool.",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "get_weather", "arguments": '{"city":"Paris"}'},
                        },
                        {
                            "id": "call_2",
                            "type": "function",
                            "function": {"name": "bad_json", "arguments": "{oops"},
                        },
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 11, "completion_tokens": 22, "total_tokens": 33},
    }
    resp = chat_to_anthropic_response(chat_resp, "claude-sonnet-4")
    assert resp == {
        "id": "msg_abc123",
        "type": "message",
        "role": "assistant",
        "model": "claude-sonnet-4",
        "content": [
            {"type": "thinking", "thinking": "Need weather data first."},
            {"type": "text", "text": "Calling tool."},
            {"type": "tool_use", "id": "call_1", "name": "get_weather", "input": {"city": "Paris"}},
            {"type": "tool_use", "id": "call_2", "name": "bad_json", "input": {}},
        ],
        "stop_reason": "tool_use",
        "stop_sequence": None,
        "usage": {"input_tokens": 11, "output_tokens": 22},
    }


@pytest.mark.parametrize(
    ("finish_reason", "expected"),
    [
        ("stop", "end_turn"),
        ("length", "max_tokens"),
        ("tool_calls", "tool_use"),
        ("function_call", "tool_use"),
    ],
)
def test_chat_to_anthropic_stop_reasons_and_reasoning_fallback(finish_reason: str, expected: str) -> None:
    chat_resp = {
        "id": "msg_existing",
        "choices": [
            {
                "finish_reason": finish_reason,
                "message": {"reasoning": "alt reasoning", "content": "ok"},
            }
        ],
        "usage": {"prompt_tokens": 5, "completion_tokens": 7},
    }
    resp = chat_to_anthropic_response(chat_resp, "claude-haiku")
    assert resp["id"] == "msg_existing"
    assert resp["stop_reason"] == expected
    assert resp["content"][0] == {"type": "thinking", "thinking": "alt reasoning"}


def test_anthropic_stream_split_chunks_thinking_text_and_tools() -> None:
    stream_lines = [
        b": keep-alive\r\n\r\n",
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [{"delta": {"reasoning_content": "Let me "}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [{"delta": {"reasoning": "think."}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [{"delta": {"content": "Café "}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [{"delta": {"content": "ready."}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_t1",
                                        "function": {"name": "search", "arguments": '{"q":'},
                                    }
                                ]
                            }
                        }
                    ],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "function": {"arguments": '"cats"}'}}
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-s1",
                    "choices": [],
                    "usage": {"prompt_tokens": 13, "completion_tokens": 21},
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        b"data: [DONE]\r\n\r\n",
    ]
    raw_stream = b"".join(stream_lines)

    translator = ChatToAnthropicStreamTranslator("claude-sonnet-4")
    out: list[bytes] = []
    for piece in _split_bytes(raw_stream, 3):
        out.extend(translator.feed_sse_bytes(piece))
    # Idempotent finish after [DONE] emits nothing extra.
    assert translator.finish() == []

    events = _parse_sse_events(out)
    names = [name for name, _ in events]
    assert names == [
        "message_start",
        "content_block_start",
        "content_block_delta",
        "content_block_delta",
        "content_block_stop",
        "content_block_start",
        "content_block_delta",
        "content_block_delta",
        "content_block_stop",
        "content_block_start",
        "content_block_delta",
        "content_block_delta",
        "content_block_stop",
        "message_delta",
        "message_stop",
    ]

    assert events[0][1]["message"]["id"] == "msg_s1"
    assert events[0][1]["message"]["model"] == "claude-sonnet-4"
    assert events[1][1]["content_block"] == {"type": "thinking", "thinking": ""}
    assert events[2][1]["delta"] == {"type": "thinking_delta", "thinking": "Let me "}
    assert events[3][1]["delta"] == {"type": "thinking_delta", "thinking": "think."}
    assert events[5][1]["content_block"] == {"type": "text", "text": ""}
    assert events[6][1]["delta"] == {"type": "text_delta", "text": "Café "}
    assert events[7][1]["delta"] == {"type": "text_delta", "text": "ready."}
    assert events[9][1]["content_block"] == {
        "type": "tool_use",
        "id": "call_t1",
        "name": "search",
        "input": {},
    }
    assert events[10][1]["delta"] == {"type": "input_json_delta", "partial_json": '{"q":'}
    assert events[11][1]["delta"] == {"type": "input_json_delta", "partial_json": '"cats"}'}
    assert events[13][1]["delta"]["stop_reason"] == "tool_use"
    assert events[13][1]["usage"] == {"input_tokens": 13, "output_tokens": 21}


def test_anthropic_stream_finish_without_done_and_empty_stream() -> None:
    translator = ChatToAnthropicStreamTranslator("claude-sonnet-4", message_id="custom")
    out = translator.feed_sse_bytes(
        b'data: {"id":"chatcmpl-x","choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}]}\n\n'
    )
    out.extend(translator.finish())
    assert translator.finish() == []
    events = _parse_sse_events(out)
    assert [n for n, _ in events] == [
        "message_start",
        "content_block_start",
        "content_block_delta",
        "content_block_stop",
        "message_delta",
        "message_stop",
    ]
    assert events[0][1]["message"]["id"] == "msg_custom"
    assert events[4][1]["delta"]["stop_reason"] == "end_turn"

    empty = ChatToAnthropicStreamTranslator("claude-sonnet-4")
    empty_events = _parse_sse_events(empty.finish())
    assert [n for n, _ in empty_events] == ["message_start", "message_delta", "message_stop"]


def test_anthropic_stream_consecutive_data_lines_without_blank_line() -> None:
    translator = ChatToAnthropicStreamTranslator("claude-sonnet-4")
    raw = (
        b'data: {"id":"c1","choices":[{"delta":{"content":"a"}}]}\n'
        b"data: [DONE]\n"
    )
    events = _parse_sse_events(translator.feed_sse_bytes(raw))
    assert any(
        name == "content_block_delta" and body["delta"] == {"type": "text_delta", "text": "a"}
        for name, body in events
    )
    assert events[-1][0] == "message_stop"


def test_responses_request_string_input_and_options() -> None:
    payload = {
        "model": "gpt-5",
        "instructions": "Answer tersely.",
        "input": "What is 2+2?",
        "max_output_tokens": 128,
        "reasoning": {"effort": "high"},
        "temperature": 0.1,
        "top_p": 0.8,
        "stream": False,
        "tools": [
            {
                "type": "function",
                "name": "calc",
                "description": "Evaluate expression",
                "parameters": {"type": "object", "properties": {"expr": {"type": "string"}}},
                "strict": True,
            }
        ],
        "tool_choice": {"type": "function", "name": "calc"},
    }
    chat = responses_to_chat_request(payload)
    assert chat == {
        "model": "gpt-5",
        "messages": [
            {"role": "system", "content": "Answer tersely."},
            {"role": "user", "content": "What is 2+2?"},
        ],
        "max_tokens": 128,
        "reasoning_effort": "high",
        "temperature": 0.1,
        "top_p": 0.8,
        "stream": False,
        "tools": [
            {
                "type": "function",
                "function": {
                    "name": "calc",
                    "description": "Evaluate expression",
                    "parameters": {"type": "object", "properties": {"expr": {"type": "string"}}},
                    "strict": True,
                },
            }
        ],
        "tool_choice": {"type": "function", "function": {"name": "calc"}},
    }


def test_responses_request_typed_items_and_coalesced_function_calls() -> None:
    payload = {
        "model": "gpt-5",
        "input": [
            {"type": "message", "role": "developer", "content": "Follow policy."},
            {
                "type": "message",
                "role": "user",
                "content": [
                    {"type": "input_text", "text": "Inspect image."},
                    {"type": "input_image", "image_url": "https://example.com/x.png", "detail": "high"},
                ],
            },
            {"type": "input_text", "text": "Extra prompt."},
            {"type": "input_image", "image_url": {"url": "data:image/png;base64,abc"}},
            {"type": "reasoning", "summary": [{"type": "summary_text", "text": "old"}]},
            {"type": "function_call", "call_id": "call_1", "name": "fn_a", "arguments": '{"a":1}'},
            {"type": "function_call", "call_id": "call_2", "name": "fn_b", "arguments": {"b": 2}},
            {"type": "function_call_output", "call_id": "call_1", "output": "res_a"},
            {"type": "function_call_output", "call_id": "call_2", "output": {"ok": True}},
        ],
        "tools": [{"type": "function", "function": {"name": "fn_a"}}],
        "tool_choice": "required",
    }
    chat = responses_to_chat_request(payload)
    assert chat["messages"] == [
        {"role": "system", "content": "Follow policy."},
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "Inspect image."},
                {"type": "image_url", "image_url": {"url": "https://example.com/x.png", "detail": "high"}},
            ],
        },
        {"role": "user", "content": "Extra prompt."},
        {"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,abc"}}]},
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": "fn_a", "arguments": '{"a":1}'}},
                {"id": "call_2", "type": "function", "function": {"name": "fn_b", "arguments": '{"b": 2}'}},
            ],
        },
        {"role": "tool", "tool_call_id": "call_1", "content": "res_a"},
        {"role": "tool", "tool_call_id": "call_2", "content": '{"ok": true}'},
    ]
    assert chat["tools"] == [{"type": "function", "function": {"name": "fn_a"}}]
    assert chat["tool_choice"] == "required"


@pytest.mark.parametrize(
    "bad_payload",
    [
        {},
        {"model": ""},
        {"model": None},
        {"model": "gpt-5", "instructions": 42},
        {"model": "gpt-5", "input": {"unexpected": True}},
        {"model": "gpt-5", "input": [123]},
        {"model": "gpt-5", "input": [{"type": "unknown"}]},
        {"model": "gpt-5", "input": [{"type": "function_call", "call_id": "c1"}]},
        {"model": "gpt-5", "input": [{"type": "function_call_output", "output": "x"}]},
        {"model": "gpt-5", "input": [{"type": "input_image"}]},
        {"model": "gpt-5", "max_output_tokens": 0},
        {"model": "gpt-5", "max_output_tokens": False},
        {"model": "gpt-5", "reasoning": "high"},
        {"model": "gpt-5", "reasoning": {"effort": ""}},
        {"model": "gpt-5", "tools": [{"type": "web_search"}]},
        {"model": "gpt-5", "tool_choice": {"type": "function"}},
        {"model": "gpt-5", "tool_choice": "invalid"},
    ],
)
def test_responses_request_validation_errors(bad_payload: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        responses_to_chat_request(bad_payload)


def test_chat_to_responses_response_reasoning_message_and_tools() -> None:
    chat_resp = {
        "id": "chatcmpl-xyz789",
        "created": 1700000000,
        "model": "upstream-model",
        "choices": [
            {
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "reasoning_content": "Plan the call.",
                    "content": "Working on it.",
                    "tool_calls": [
                        {
                            "id": "call_r1",
                            "type": "function",
                            "function": {"name": "lookup", "arguments": '{"id":7}'},
                        }
                    ],
                },
            }
        ],
        "usage": {"prompt_tokens": 10, "completion_tokens": 15, "total_tokens": 25},
    }
    resp = chat_to_responses_response(chat_resp, "gpt-5")
    assert resp["id"] == "resp_xyz789"
    assert resp["object"] == "response"
    assert resp["created_at"] == 1700000000
    assert resp["status"] == "completed"
    assert resp["model"] == "gpt-5"
    assert resp["usage"] == {"input_tokens": 10, "output_tokens": 15, "total_tokens": 25}
    assert len(resp["output"]) == 3
    assert resp["output"][0]["type"] == "reasoning"
    assert resp["output"][0]["summary"] == [{"type": "summary_text", "text": "Plan the call."}]
    assert resp["output"][1]["type"] == "message"
    assert resp["output"][1]["status"] == "completed"
    assert resp["output"][1]["role"] == "assistant"
    assert resp["output"][1]["content"] == [{"type": "output_text", "text": "Working on it.", "annotations": []}]
    assert resp["output"][2]["type"] == "function_call"
    assert resp["output"][2]["status"] == "completed"
    assert resp["output"][2]["call_id"] == "call_r1"
    assert resp["output"][2]["name"] == "lookup"
    assert resp["output"][2]["arguments"] == '{"id":7}'


def test_responses_stream_split_chunks_reasoning_text_and_tools() -> None:
    stream_lines = [
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-rstream",
                    "created": 1700000123,
                    "choices": [{"delta": {"reasoning_content": "Step 1."}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-rstream",
                    "choices": [{"delta": {"content": "Hel"}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-rstream",
                    "choices": [{"delta": {"content": "lo 世界"}}],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-rstream",
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_fn1",
                                        "function": {"name": "ping", "arguments": '{"host":'},
                                    }
                                ]
                            }
                        }
                    ],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-rstream",
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {"index": 0, "function": {"arguments": '"local"}'}}
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        (
            "data: "
            + json.dumps(
                {
                    "id": "chatcmpl-rstream",
                    "choices": [],
                    "usage": {"prompt_tokens": 20, "completion_tokens": 30, "total_tokens": 50},
                }
            )
            + "\r\n\r\n"
        ).encode("utf-8"),
        b"data: [DONE]\r\n\r\n",
    ]
    raw_stream = b"".join(stream_lines)

    translator = ChatToResponsesStreamTranslator("gpt-5")
    out: list[bytes] = []
    for piece in _split_bytes(raw_stream, 2):
        out.extend(translator.feed_sse_bytes(piece))
    assert translator.finish() == []

    events = _parse_sse_events(out)
    names = [name for name, _ in events]
    assert names == [
        "response.created",
        "response.output_item.added",
        "response.reasoning_summary_text.delta",
        "response.output_item.done",
        "response.output_item.added",
        "response.output_text.delta",
        "response.output_text.delta",
        "response.output_item.done",
        "response.output_item.added",
        "response.function_call_arguments.delta",
        "response.function_call_arguments.delta",
        "response.output_item.done",
        "response.completed",
    ]
    seq_nums = [body["sequence_number"] for _, body in events]
    assert seq_nums == list(range(len(events)))

    created_resp = events[0][1]["response"]
    assert created_resp["id"] == "resp_rstream"
    assert created_resp["created_at"] == 1700000123
    assert created_resp["status"] == "in_progress"
    assert created_resp["model"] == "gpt-5"

    completed_resp = events[-1][1]["response"]
    assert completed_resp["id"] == "resp_rstream"
    assert completed_resp["status"] == "completed"
    assert completed_resp["usage"] == {"input_tokens": 20, "output_tokens": 30, "total_tokens": 50}
    assert len(completed_resp["output"]) == 3
    assert completed_resp["output"][0]["summary"] == [{"type": "summary_text", "text": "Step 1."}]
    assert completed_resp["output"][1]["content"] == [{"type": "output_text", "text": "Hello 世界", "annotations": []}]
    assert completed_resp["output"][2]["arguments"] == '{"host":"local"}'
    assert completed_resp["output"][2]["call_id"] == "call_fn1"


def test_responses_stream_finish_without_done_and_empty_stream() -> None:
    translator = ChatToResponsesStreamTranslator("gpt-5", response_id="fixed")
    out = translator.feed_sse_bytes(
        b'data: {"id":"chatcmpl-z","choices":[{"delta":{"content":"done"}}]}\n\n'
    )
    out.extend(translator.finish())
    assert translator.finish() == []

    events = _parse_sse_events(out)
    assert [n for n, _ in events] == [
        "response.created",
        "response.output_item.added",
        "response.output_text.delta",
        "response.output_item.done",
        "response.completed",
    ]
    assert events[-1][1]["response"]["id"] == "resp_fixed"
    assert events[-1][1]["response"]["output"][0]["content"][0]["text"] == "done"

    empty = ChatToResponsesStreamTranslator("gpt-5")
    empty_events = _parse_sse_events(empty.finish())
    assert [n for n, _ in empty_events] == ["response.created", "response.completed"]
    assert empty_events[-1][1]["response"]["output"] == []
