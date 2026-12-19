"""Unit tests for the Amazon Bedrock OpenAI-compatible adapter and GitHub Actions CI workflow."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from minusgateway.models import AccountSlot, ProviderSpec
from minusgateway.providers.adapters.bedrock import (
    BedrockOpenAIAdapter,
    bedrock_mantle_base_url,
    bedrock_runtime_base_url,
)
from minusgateway.providers.base import ProviderAdapter

REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _make_bedrock_spec(
    *,
    supports_stream_options: bool = True,
    drop_params: tuple[str, ...] = (),
) -> ProviderSpec:
    return ProviderSpec(
        slug="bedrock",
        protocol="bedrock-openai",
        base_url=bedrock_runtime_base_url("us-east-1"),
        env_vars=("AWS_BEARER_TOKEN_BEDROCK",),
        auth_type="bearer",
        supports_stream_options=supports_stream_options,
        drop_params=drop_params,
    )


def _make_bedrock_slot(base_url: str | None = None) -> AccountSlot:
    return AccountSlot(
        id="bedrock-0",
        provider="bedrock",
        protocol="bedrock-openai",
        base_url=base_url or bedrock_runtime_base_url("us-east-1"),
        api_key="bedrock-bearer-mock-token",
        quota_group="bedrock-proj-0",
        source_var="AWS_BEARER_TOKEN_BEDROCK",
    )


def test_ci_workflow_yaml_matrix_and_starlette_assertion() -> None:
    raw_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    workflow = yaml.safe_load(raw_text)
    assert isinstance(workflow, dict)

    triggers = workflow.get("on") if "on" in workflow else workflow.get(True)
    assert isinstance(triggers, dict)
    for event_name in ("push", "pull_request"):
        assert event_name in triggers
        branches = triggers[event_name]["branches"]
        assert "master" in branches
        assert "main" in branches

    jobs = workflow["jobs"]
    assert isinstance(jobs, dict)
    test_job = jobs["test"]
    assert test_job["runs-on"] == "ubuntu-latest"
    matrix_versions = [str(v) for v in test_job["strategy"]["matrix"]["python-version"]]
    assert matrix_versions == ["3.11", "3.12", "3.13"]

    test_runs = "\n".join(str(step.get("run", "")) for step in test_job["steps"])
    assert ".[dev]" in test_runs
    assert "starlette>=1.0.1" in test_runs
    assert "pytest -q --ignore=tests/smoke" in test_runs

    smoke_job = jobs["webui-smoke"]
    assert smoke_job["runs-on"] == "ubuntu-latest"
    setup_steps = [
        step for step in smoke_job["steps"] if str(step.get("uses", "")).startswith("actions/setup-python@")
    ]
    assert len(setup_steps) == 1
    assert str(setup_steps[0]["with"]["python-version"]) == "3.13"

    smoke_runs = "\n".join(str(step.get("run", "")) for step in smoke_job["steps"])
    assert ".[dev]" in smoke_runs
    assert "playwright install" in smoke_runs
    assert "chromium" in smoke_runs
    assert "pytest -q tests/smoke" in smoke_runs


def test_bedrock_url_builders_and_region_validation() -> None:
    assert bedrock_runtime_base_url() == "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1"
    assert bedrock_runtime_base_url("eu-central-1") == "https://bedrock-runtime.eu-central-1.amazonaws.com/openai/v1"
    assert (
        bedrock_runtime_base_url("ap-southeast-2")
        == "https://bedrock-runtime.ap-southeast-2.amazonaws.com/openai/v1"
    )
    assert bedrock_runtime_base_url("us-gov-west-1") == "https://bedrock-runtime.us-gov-west-1.amazonaws.com/openai/v1"

    assert bedrock_mantle_base_url() == "https://bedrock-mantle.us-east-1.api.aws/v1"
    assert bedrock_mantle_base_url("eu-west-1") == "https://bedrock-mantle.eu-west-1.api.aws/v1"

    invalid_regions = [
        "",
        "us-east",
        "us-1",
        "US-EAST-1",
        "us_east_1",
        " us-east-1",
        "us-east-1\n",
        "us-east-1/../../169.254.169.254",
        "us-east-1?x=1",
        "12-east-1",
    ]
    for region in invalid_regions:
        with pytest.raises(ValueError, match="Invalid AWS region"):
            bedrock_runtime_base_url(region)
        with pytest.raises(ValueError, match="Invalid AWS region"):
            bedrock_mantle_base_url(region)


def test_bedrock_adapter_models_request_and_response_envelopes() -> None:
    adapter = BedrockOpenAIAdapter()
    assert isinstance(adapter, ProviderAdapter)
    assert adapter.protocol_name == "bedrock-openai"

    spec = _make_bedrock_spec()
    slot = _make_bedrock_slot(base_url=f"{bedrock_runtime_base_url('us-west-2')}/")

    models_req = adapter.build_models_request(slot, spec)
    assert models_req.method == "GET"
    assert models_req.url == "https://bedrock-runtime.us-west-2.amazonaws.com/openai/v1/models"
    assert models_req.headers["Authorization"] == "Bearer bedrock-bearer-mock-token"
    assert models_req.headers["X-MinusGateway-Hop"] == "1"
    assert models_req.json_body is None

    openai_models = adapter.parse_models_response(
        {
            "object": "list",
            "data": [
                {
                    "id": "openai.gpt-oss-120b-1:0",
                    "owned_by": "openai",
                    "created": 1750000000,
                    "limit": {"context": 131072},
                }
            ],
        },
        spec,
    )
    assert len(openai_models) == 1
    assert openai_models[0].id == "openai.gpt-oss-120b-1:0"
    assert openai_models[0].providers == ["bedrock"]
    assert openai_models[0].owned_by == "openai"
    assert openai_models[0].created == 1750000000
    assert openai_models[0].metadata["context_window"] == 131072

    bedrock_models = adapter.parse_models_response(
        {
            "modelSummaries": [
                {
                    "modelId": "anthropic.claude-sonnet-4-20250514-v1:0",
                    "providerName": "Anthropic",
                    "inputModalities": ["TEXT"],
                },
                {
                    "modelId": "amazon.nova-micro-v1:0",
                    "providerName": "   ",
                },
                {"modelId": ""},
                {"modelId": 123},
                {"otherKey": "missing-id"},
                "not-a-dict",
            ]
        },
        spec,
    )
    assert [m.id for m in bedrock_models] == [
        "anthropic.claude-sonnet-4-20250514-v1:0",
        "amazon.nova-micro-v1:0",
    ]
    assert bedrock_models[0].owned_by == "Anthropic"
    assert bedrock_models[0].providers == ["bedrock"]
    assert bedrock_models[0].metadata["inputModalities"] == ["TEXT"]
    assert "modelId" not in bedrock_models[0].metadata
    assert bedrock_models[1].owned_by == "bedrock"

    bad_payloads: list[Any] = [{}, {"modelSummaries": "invalid"}, {"data": "invalid", "modelSummaries": None}, []]
    for bad in bad_payloads:
        assert adapter.parse_models_response(bad, spec) == []


def test_bedrock_adapter_chat_and_embeddings_sanitization_and_stream_options() -> None:
    adapter = BedrockOpenAIAdapter()
    spec_no_stream_opts = _make_bedrock_spec(
        supports_stream_options=False,
        drop_params=("parallel_tool_calls",),
    )
    spec_with_stream_opts = _make_bedrock_spec(supports_stream_options=True)
    slot = _make_bedrock_slot()

    chat_req = adapter.build_chat_request(
        {
            "model": "bedrock:openai.gpt-oss-120b-1:0",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": True,
            "stream_options": {"include_usage": True},
            "parallel_tool_calls": True,
            "api_base": "http://169.254.169.254",
            "base_url": "http://127.0.0.1:8000",
            "proxy": "http://evil.proxy:8080",
            "http_proxy": "http://evil.proxy:8080",
            "HTTPS_PROXY": "http://evil.proxy:8443",
        },
        slot,
        spec_no_stream_opts,
        "openai.gpt-oss-120b-1:0",
        include_stream_usage=True,
    )
    assert chat_req.method == "POST"
    assert chat_req.url == "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/chat/completions"
    assert chat_req.headers["Authorization"] == "Bearer bedrock-bearer-mock-token"
    assert chat_req.headers["X-MinusGateway-Hop"] == "1"
    assert chat_req.headers["Content-Type"] == "application/json"
    assert chat_req.json_body is not None
    assert chat_req.json_body["model"] == "openai.gpt-oss-120b-1:0"
    assert "stream_options" not in chat_req.json_body
    assert "parallel_tool_calls" not in chat_req.json_body
    for forbidden in ("api_base", "base_url", "proxy", "http_proxy", "HTTPS_PROXY"):
        assert forbidden not in chat_req.json_body

    stream_req = adapter.build_chat_request(
        {
            "model": "openai.gpt-oss-120b-1:0",
            "messages": [{"role": "user", "content": "hello"}],
            "stream": True,
        },
        slot,
        spec_with_stream_opts,
        "openai.gpt-oss-120b-1:0",
        include_stream_usage=True,
    )
    assert stream_req.json_body is not None
    assert stream_req.json_body["stream_options"] == {"include_usage": True}

    emb_req = adapter.build_embeddings_request(
        {
            "model": "amazon.titan-embed-text-v2:0",
            "input": "test text",
            "base_url": "http://127.0.0.1:9999",
            "proxy": "http://evil.proxy:8080",
        },
        slot,
        spec_with_stream_opts,
        "amazon.titan-embed-text-v2:0",
    )
    assert emb_req.method == "POST"
    assert emb_req.url == "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/embeddings"
    assert emb_req.headers["Authorization"] == "Bearer bedrock-bearer-mock-token"
    assert emb_req.headers["X-MinusGateway-Hop"] == "1"
    assert emb_req.json_body == {
        "model": "amazon.titan-embed-text-v2:0",
        "input": "test text",
    }
