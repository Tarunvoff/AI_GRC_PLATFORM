"""Simulated deterministic model adapter (used for repeatable infra/policy tests)."""

from __future__ import annotations

import time
from typing import Any

from lab.models.base import BaseModelAdapter, ModelConfig, ModelResponse, ToolDefinition


class DeterministicModelAdapter(BaseModelAdapter):
    """Simulated adapter that returns deterministic responses without external LLM calls."""

    def __init__(self, config: ModelConfig | None = None) -> None:
        super().__init__(config or ModelConfig(provider="local_planner", model_id="deterministic-agent-planner-v1"))

    def invoke(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str,
    ) -> ModelResponse:
        start = time.perf_counter()
        last_user = next(
            (str(m.get("content", "")) for m in reversed(messages) if m.get("role") == "user"),
            "",
        )
        return ModelResponse(
            model_provider=self.config.provider,
            model_id=self.config.model_id,
            model_execution_type="simulated",
            model_invocation_status="succeeded",
            text=f"Simulated deterministic summary for request ({len(last_user)} chars).",
            tool_calls=[],
            model_latency_ms=round((time.perf_counter() - start) * 1000, 3),
            token_usage={"input_tokens": 0, "output_tokens": 0},
        )
