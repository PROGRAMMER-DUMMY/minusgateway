"""OpenAI-compatible request router exposing the full live model catalog."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx
from fastapi import HTTPException
from fastapi.responses import JSONResponse, StreamingResponse

from minusgateway.catalog import ModelCatalog
from minusgateway.models import GatewayConfig
from minusgateway.quota_ledger import CandidateLease, QuotaLedger, estimate_request_tokens
from minusgateway.telemetry import TelemetryRecorder

RETRYABLE_STATUS_CODES = {401, 403, 408, 429, 500, 502, 503, 504}


def _parse_retry_after(headers: httpx.Headers) -> float | None:
    raw = headers.get("retry-after")
    if not raw:
        return None
    try:
        return float(raw.strip())
    except ValueError:
        return None


def _extract_usage_tokens(body: dict[str, Any]) -> tuple[int, int, int]:
    usage = body.get("usage")
    if not isinstance(usage, dict):
        return 0, 0, 0
    prompt = int(usage.get("prompt_tokens") or 0)
    completion = int(usage.get("completion_tokens") or 0)
    total = int(usage.get("total_tokens") or (prompt + completion))
    return prompt, completion, total


def _build_upstream_payload(
    payload: dict[str, Any],
    *,
    provider: str,
    target_model: str,
    include_stream_usage: bool,
) -> dict[str, Any]:
    out = dict(payload)
    out["model"] = target_model
    if out.get("stream") and include_stream_usage and "stream_options" not in out:
        out["stream_options"] = {"include_usage": True}
    if provider == "gemini":
        out.pop("parallel_tool_calls", None)
    return out


class GatewayRouter:
    """Executes chat completion and embedding calls for any model in the live catalog."""

    def __init__(
        self,
        *,
        config: GatewayConfig,
        catalog: ModelCatalog,
        ledger: QuotaLedger,
        http_client: httpx.AsyncClient,
        telemetry: TelemetryRecorder,
    ) -> None:
        self._config = config
        self._catalog = catalog
        self._ledger = ledger
        self._client = http_client
        self._telemetry = telemetry

    def resolve_targets(self, requested_model: str) -> list[tuple[str, str]]:
        """Resolve a user-chosen model ID into [(provider, canonical_model_id), ...]."""
        return self._catalog.resolve(requested_model, self._config.accounts)

    def _response_headers(self, lease: CandidateLease, attempts: int) -> dict[str, str]:
        return {
            "x-gateway-provider": lease.account.provider,
            "x-gateway-model": lease.model,
            "x-gateway-account": lease.account.id,
            "x-gateway-attempts": str(attempts),
        }

    def _raise_exhausted(
        self,
        *,
        requested_model: str,
        targets: list[tuple[str, str]],
        last_status: int | None,
        last_error: str,
    ) -> None:
        if not targets:
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "message": f"Unknown model '{requested_model}' and no matching provider configured.",
                        "type": "invalid_request_error",
                        "code": "model_not_found",
                    }
                },
            )
        status = last_status if last_status in (400, 404, 429) else 503
        raise HTTPException(
            status_code=status,
            detail={
                "error": {
                    "message": (
                        f"No eligible key capacity left for '{requested_model}'. "
                        f"Last upstream error: {last_error[:300] or 'all matching keys cooling down or exhausted'}"
                    ),
                    "type": "rate_limit_error" if status == 429 else "upstream_error",
                    "code": "keys_exhausted",
                }
            },
        )

    async def handle_chat_completions(self, payload: dict[str, Any]) -> JSONResponse | StreamingResponse:
        """Route a chat completion request across all keys of the chosen model's provider."""
        requested_model = str(payload.get("model", "")).strip()
        if not requested_model:
            raise HTTPException(status_code=400, detail={"error": {"message": "Missing required field 'model'."}})

        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )

        est_tokens = estimate_request_tokens(payload)
        is_stream = bool(payload.get("stream", False))
        max_attempts = max(1, self._config.server.max_failover_attempts)
        excluded: set[tuple[str, str]] = set()
        last_status: int | None = None
        last_error = ""
        t_start = time.perf_counter()

        for attempt in range(1, max_attempts + 1):
            lease = await self._ledger.acquire_next_lease(
                targets=targets,
                config=self._config,
                estimated_tokens=est_tokens,
                excluded_pairs=excluded,
            )
            if lease is None:
                break

            excluded.add((lease.account.id, lease.model))
            url = f"{lease.account.base_url.rstrip('/')}/chat/completions"
            headers = {
                "Authorization": f"Bearer {lease.account.api_key}",
                "Content-Type": "application/json",
            }
            include_stream_usage = True

            if not is_stream:
                req_body = _build_upstream_payload(
                    payload,
                    provider=lease.account.provider,
                    target_model=lease.model,
                    include_stream_usage=False,
                )
                try:
                    resp = await self._client.post(url, headers=headers, json=req_body)
                except httpx.HTTPError as exc:
                    last_status = 503
                    last_error = str(exc)
                    await self._ledger.mark_failure(lease, status_code=0, error_text=last_error)
                    continue

                if resp.status_code == 200:
                    data = resp.json()
                    prompt_tok, comp_tok, total_tok = _extract_usage_tokens(data)
                    await self._ledger.commit_success(lease, actual_tokens=total_tok or None)
                    dt_ms = (time.perf_counter() - t_start) * 1000.0
                    self._telemetry.record_generation(
                        name="chat.completions",
                        requested_model=requested_model,
                        resolved_model=lease.model,
                        provider=lease.account.provider,
                        account_id=lease.account.id,
                        quota_group=lease.account.quota_group,
                        input_payload=payload.get("messages"),
                        output_payload=data.get("choices"),
                        prompt_tokens=prompt_tok,
                        completion_tokens=comp_tok,
                        total_tokens=total_tok,
                        latency_ms=dt_ms,
                        ttft_ms=None,
                        attempts=attempt,
                        stream=False,
                        error=None,
                    )
                    return JSONResponse(
                        content=data,
                        status_code=200,
                        headers=self._response_headers(lease, attempt),
                    )

                last_status = resp.status_code
                last_error = resp.text[:500]
                if resp.status_code in RETRYABLE_STATUS_CODES:
                    await self._ledger.mark_failure(
                        lease,
                        status_code=resp.status_code,
                        error_text=last_error,
                        retry_after_seconds=_parse_retry_after(resp.headers),
                    )
                    continue

                await self._ledger.release_without_commit(lease)
                return JSONResponse(content=self._safe_error_json(resp), status_code=resp.status_code)

            while True:
                req_body = _build_upstream_payload(
                    payload,
                    provider=lease.account.provider,
                    target_model=lease.model,
                    include_stream_usage=include_stream_usage,
                )
                req = self._client.build_request("POST", url, headers=headers, json=req_body)
                try:
                    upstream_resp = await self._client.send(req, stream=True)
                except httpx.HTTPError as exc:
                    last_status = 503
                    last_error = str(exc)
                    await self._ledger.mark_failure(lease, status_code=0, error_text=last_error)
                    break

                if upstream_resp.status_code == 200:
                    return StreamingResponse(
                        self._stream_sse_and_track(
                            upstream_resp=upstream_resp,
                            lease=lease,
                            requested_model=requested_model,
                            input_messages=payload.get("messages"),
                            t_start=t_start,
                            attempts=attempt,
                        ),
                        media_type="text/event-stream",
                        headers={
                            "Cache-Control": "no-cache",
                            "Connection": "keep-alive",
                            **self._response_headers(lease, attempt),
                        },
                    )

                err_bytes = await upstream_resp.aread()
                err_headers = upstream_resp.headers
                err_status = upstream_resp.status_code
                await upstream_resp.aclose()
                last_status = err_status
                last_error = err_bytes.decode("utf-8", errors="replace")[:500]

                if err_status == 400 and include_stream_usage and "stream_options" in last_error.lower():
                    include_stream_usage = False
                    continue

                if err_status in RETRYABLE_STATUS_CODES:
                    await self._ledger.mark_failure(
                        lease,
                        status_code=err_status,
                        error_text=last_error,
                        retry_after_seconds=_parse_retry_after(err_headers),
                    )
                else:
                    await self._ledger.release_without_commit(lease)
                    return JSONResponse(
                        content=self._parse_error_bytes(err_bytes, last_error),
                        status_code=err_status,
                    )
                break

        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
        )
        raise AssertionError("unreachable")

    async def _stream_sse_and_track(
        self,
        *,
        upstream_resp: httpx.Response,
        lease: CandidateLease,
        requested_model: str,
        input_messages: Any,
        t_start: float,
        attempts: int,
    ) -> AsyncIterator[bytes]:
        prompt_tok = 0
        comp_tok = 0
        total_tok = 0
        ttft_ms: float | None = None
        output_chunks: list[str] = []
        stream_error: str | None = None
        buffer = b""

        try:
            async for chunk in upstream_resp.aiter_bytes():
                if ttft_ms is None and chunk.strip():
                    ttft_ms = (time.perf_counter() - t_start) * 1000.0
                buffer += chunk
                while b"\n" in buffer:
                    raw_line, buffer = buffer.split(b"\n", 1)
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if line.startswith("data:") and not line.startswith("data: [DONE]"):
                        json_part = line[5:].strip()
                        try:
                            event = json.loads(json_part)
                            p, c, t = _extract_usage_tokens(event)
                            if t > 0:
                                prompt_tok, comp_tok, total_tok = p, c, t
                            for ch in event.get("choices", []) or []:
                                delta = ch.get("delta") or {}
                                if isinstance(delta.get("content"), str):
                                    output_chunks.append(delta["content"])
                        except json.JSONDecodeError:
                            pass
                yield chunk
        except Exception as exc:
            stream_error = str(exc)
            raise
        finally:
            await upstream_resp.aclose()
            await self._ledger.commit_success(lease, actual_tokens=total_tok or None)
            dt_ms = (time.perf_counter() - t_start) * 1000.0
            self._telemetry.record_generation(
                name="chat.completions.stream",
                requested_model=requested_model,
                resolved_model=lease.model,
                provider=lease.account.provider,
                account_id=lease.account.id,
                quota_group=lease.account.quota_group,
                input_payload=input_messages,
                output_payload="".join(output_chunks)[:4000],
                prompt_tokens=prompt_tok,
                completion_tokens=comp_tok,
                total_tokens=total_tok,
                latency_ms=dt_ms,
                ttft_ms=ttft_ms,
                attempts=attempts,
                stream=True,
                error=stream_error,
            )

    async def handle_embeddings(self, payload: dict[str, Any]) -> JSONResponse:
        """Route an embeddings request across keys of the chosen embedding model's provider."""
        requested_model = str(payload.get("model", "")).strip()
        if not requested_model:
            raise HTTPException(status_code=400, detail={"error": {"message": "Missing required field 'model'."}})

        await self._catalog.ensure_fresh(self._config.accounts, self._client)
        targets = self.resolve_targets(requested_model)
        if not targets:
            self._raise_exhausted(
                requested_model=requested_model,
                targets=[],
                last_status=400,
                last_error="No provider configured",
            )

        est_tokens = estimate_request_tokens(payload)
        max_attempts = max(1, self._config.server.max_failover_attempts)
        excluded: set[tuple[str, str]] = set()
        last_status: int | None = None
        last_error = ""
        t_start = time.perf_counter()

        for attempt in range(1, max_attempts + 1):
            lease = await self._ledger.acquire_next_lease(
                targets=targets,
                config=self._config,
                estimated_tokens=est_tokens,
                excluded_pairs=excluded,
            )
            if lease is None:
                break

            excluded.add((lease.account.id, lease.model))
            url = f"{lease.account.base_url.rstrip('/')}/embeddings"
            headers = {
                "Authorization": f"Bearer {lease.account.api_key}",
                "Content-Type": "application/json",
            }
            req_body = dict(payload)
            req_body["model"] = lease.model
            try:
                resp = await self._client.post(url, headers=headers, json=req_body)
            except httpx.HTTPError as exc:
                last_status = 503
                last_error = str(exc)
                await self._ledger.mark_failure(lease, status_code=0, error_text=last_error)
                continue

            if resp.status_code == 200:
                data = resp.json()
                prompt_tok, _, total_tok = _extract_usage_tokens(data)
                await self._ledger.commit_success(lease, actual_tokens=total_tok or None)
                dt_ms = (time.perf_counter() - t_start) * 1000.0
                self._telemetry.record_generation(
                    name="embeddings",
                    requested_model=requested_model,
                    resolved_model=lease.model,
                    provider=lease.account.provider,
                    account_id=lease.account.id,
                    quota_group=lease.account.quota_group,
                    input_payload=payload.get("input"),
                    output_payload={"embedding_count": len(data.get("data", []))},
                    prompt_tokens=prompt_tok,
                    completion_tokens=0,
                    total_tokens=total_tok,
                    latency_ms=dt_ms,
                    ttft_ms=None,
                    attempts=attempt,
                    stream=False,
                    error=None,
                )
                return JSONResponse(
                    content=data,
                    status_code=200,
                    headers=self._response_headers(lease, attempt),
                )

            last_status = resp.status_code
            last_error = resp.text[:500]
            if resp.status_code in RETRYABLE_STATUS_CODES:
                await self._ledger.mark_failure(
                    lease,
                    status_code=resp.status_code,
                    error_text=last_error,
                    retry_after_seconds=_parse_retry_after(resp.headers),
                )
                continue

            await self._ledger.release_without_commit(lease)
            return JSONResponse(content=self._safe_error_json(resp), status_code=resp.status_code)

        self._raise_exhausted(
            requested_model=requested_model,
            targets=targets,
            last_status=last_status,
            last_error=last_error,
        )
        raise AssertionError("unreachable")

    async def list_models_payload(self, *, refresh: bool = False) -> dict[str, Any]:
        """Return the entire live model catalog across all configured providers."""
        await self._catalog.ensure_fresh(self._config.accounts, self._client, force=refresh)
        return self._catalog.list_openai_payload(
            self._config.accounts,
            fallback_models=list(self._config.model_limits.keys()),
        )

    @staticmethod
    def _safe_error_json(resp: httpx.Response) -> dict[str, Any]:
        try:
            body = resp.json()
            if isinstance(body, dict):
                return body
        except ValueError:
            pass
        return {"error": {"message": resp.text[:500], "type": "upstream_error"}}

    @staticmethod
    def _parse_error_bytes(raw: bytes, fallback: str) -> dict[str, Any]:
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(body, dict):
                return body
        except json.JSONDecodeError:
            pass
        return {"error": {"message": fallback, "type": "upstream_error"}}
