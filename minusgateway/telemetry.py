"""Fail-open Langfuse v5 telemetry wrapper for gateway requests."""

from __future__ import annotations

import asyncio
import datetime
import logging
from typing import Any

from langfuse import Langfuse

from minusgateway.models import LangfuseSettings

logger = logging.getLogger("minusgateway.telemetry")


class TelemetryRecorder:
    """Async fail-open telemetry logger backed by Langfuse."""

    def __init__(self, settings: LangfuseSettings) -> None:
        self._settings = settings
        self._client: Langfuse | None = None
        if settings.enabled:
            try:
                self._client = Langfuse(
                    public_key=settings.public_key,
                    secret_key=settings.secret_key,
                    base_url=settings.base_url,
                )
            except Exception as exc:
                logger.warning("Langfuse initialization disabled due to error: %s", exc)
                self._client = None

    @property
    def enabled(self) -> bool:
        return self._client is not None

    def _emit_sync(
        self,
        *,
        name: str,
        requested_model: str,
        resolved_model: str,
        provider: str,
        account_id: str,
        quota_group: str,
        input_payload: Any,
        output_payload: Any,
        prompt_tokens: int,
        completion_tokens: int,
        total_tokens: int,
        latency_ms: float,
        ttft_ms: float | None,
        attempts: int,
        stream: bool,
        error: str | None,
    ) -> None:
        if self._client is None:
            return
        try:
            obs = self._client.start_observation(
                name=name,
                as_type="generation",
                model=resolved_model,
                input=input_payload,
                metadata={
                    "requested_model": requested_model,
                    "provider": provider,
                    "account_id": account_id,
                    "quota_group": quota_group,
                    "attempts": attempts,
                    "stream": stream,
                    "latency_ms": round(latency_ms, 2),
                    "ttft_ms": round(ttft_ms, 2) if ttft_ms is not None else None,
                },
            )
            update_kwargs: dict[str, Any] = {
                "output": output_payload,
                "usage_details": {
                    "input": prompt_tokens,
                    "output": completion_tokens,
                    "total": total_tokens,
                },
            }
            if ttft_ms is not None:
                # Approximate completion start timestamp from current UTC time
                update_kwargs["completion_start_time"] = datetime.datetime.now(datetime.timezone.utc)
            if error:
                update_kwargs["level"] = "ERROR"
                update_kwargs["status_message"] = error[:500]
            obs.update(**update_kwargs)
            obs.end()
        except Exception as exc:
            logger.debug("Langfuse trace emission failed (ignored): %s", exc)

    def record_generation(self, **kwargs: Any) -> None:
        """Schedule non-blocking trace emission on the active event loop."""
        if self._client is None:
            return
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(asyncio.to_thread(self._emit_sync, **kwargs))
        except RuntimeError:
            self._emit_sync(**kwargs)

    def flush_and_shutdown(self) -> None:
        """Flush buffered Langfuse spans during app shutdown."""
        if self._client is None:
            return
        try:
            self._client.flush()
            self._client.shutdown()
        except Exception as exc:
            logger.debug("Langfuse shutdown failed (ignored): %s", exc)
