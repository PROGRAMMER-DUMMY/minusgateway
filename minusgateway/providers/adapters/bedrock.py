"""Amazon Bedrock OpenAI-compatible runtime adapter."""

from __future__ import annotations

import re
from typing import Any

from minusgateway.models import AccountSlot, CatalogModel, ProviderSpec
from minusgateway.providers.adapters.openai_compat import OpenAICompatAdapter
from minusgateway.providers.base import UpstreamRequest

_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+\Z")


def _validate_aws_region(region: str) -> str:
    """Validate an AWS region code before interpolating it into an endpoint hostname."""
    if not isinstance(region, str) or not _AWS_REGION_RE.match(region):
        raise ValueError(
            f"Invalid AWS region {region!r}; expected pattern ^[a-z]{{2}}(?:-[a-z]+)+-\\d+$"
        )
    return region


def bedrock_runtime_base_url(region: str = "us-east-1") -> str:
    """Build the Amazon Bedrock runtime OpenAI-compatible base URL for a validated region."""
    validated = _validate_aws_region(region)
    return f"https://bedrock-runtime.{validated}.amazonaws.com/openai/v1"


def bedrock_mantle_base_url(region: str = "us-east-1") -> str:
    """Build the Amazon Bedrock Mantle OpenAI-compatible base URL for a validated region."""
    validated = _validate_aws_region(region)
    return f"https://bedrock-mantle.{validated}.api.aws/v1"


class BedrockOpenAIAdapter(OpenAICompatAdapter):
    """Adapter for Amazon Bedrock OpenAI-compatible endpoints using AWS_BEARER_TOKEN_BEDROCK."""

    protocol_name: str = "bedrock-openai"

    def build_headers(self, slot: AccountSlot, spec: ProviderSpec) -> dict[str, str]:
        """Build outbound headers with Bearer auth from slot.api_key and hop detection."""
        headers = super().build_headers(slot, spec)
        if spec.auth_type.strip().lower() == "bearer" and slot.api_key:
            headers["Authorization"] = f"Bearer {slot.api_key}"
        headers["X-MinusGateway-Hop"] = "1"
        return headers

    def build_models_request(self, slot: AccountSlot, spec: ProviderSpec) -> UpstreamRequest:
        """Construct GET /models request for Bedrock OpenAI-compatible model discovery."""
        url = f"{slot.base_url.rstrip('/')}/models"
        return UpstreamRequest(
            method="GET",
            url=url,
            headers=self.build_headers(slot, spec),
            json_body=None,
        )

    def parse_models_response(self, payload: dict[str, Any], spec: ProviderSpec) -> list[CatalogModel]:
        """Parse OpenAI {'data': [...]} or Bedrock {'modelSummaries': [...]} model payloads safely."""
        if not isinstance(payload, dict):
            return []

        if isinstance(payload.get("data"), list):
            return super().parse_models_response(payload, spec)

        items = payload.get("modelSummaries")
        if not isinstance(items, list):
            return []

        models: list[CatalogModel] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_model_id = item.get("modelId")
            model_id = raw_model_id.strip() if isinstance(raw_model_id, str) else ""
            if not model_id:
                continue

            raw_provider_name = item.get("providerName")
            owned_by = (
                raw_provider_name.strip()
                if isinstance(raw_provider_name, str) and raw_provider_name.strip()
                else spec.slug
            )
            metadata = {k: v for k, v in item.items() if k != "modelId"}
            models.append(
                CatalogModel(
                    id=model_id,
                    providers=[spec.slug],
                    owned_by=owned_by,
                    created=1700000000,
                    metadata=metadata,
                )
            )
        return models
