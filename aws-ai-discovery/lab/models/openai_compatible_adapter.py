"""OpenAI-compatible HTTP model adapter with tool calling and safe retries."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any

from lab.models.base import (
    BaseModelAdapter,
    ModelConfig,
    ModelResponse,
    ToolCallRequest,
    ToolDefinition,
)


class OpenAICompatibleAdapter(BaseModelAdapter):
    """Real model adapter for OpenAI-compatible /v1/chat/completions endpoints."""

    def invoke(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str,
    ) -> ModelResponse:
        start = time.perf_counter()
        base_url = (self.config.base_url or "https://api.openai.com/v1").rstrip("/")
        api_key = os.getenv("MODEL_API_KEY") or os.getenv("OPENAI_API_KEY")
        if not api_key:
            return ModelResponse(
                model_provider=self.config.provider,
                model_id=self.config.model_id,
                model_execution_type="real",
                model_invocation_status="failed",
                model_latency_ms=0.0,
                error_message="Missing MODEL_API_KEY / OPENAI_API_KEY environment variable.",
            )

        payload: dict[str, Any] = {
            "model": self.config.model_id,
            "messages": [{"role": "system", "content": system_prompt}, *messages],
            "max_tokens": self.config.max_tokens,
            "temperature": self.config.temperature,
        }
        if tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in tools
            ]

        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }

        last_err: str | None = None
        for attempt in range(self.config.max_retries + 1):
            try:
                req = urllib.request.Request(
                    f"{base_url}/chat/completions", data=body, headers=headers, method="POST"
                )
                with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                    raw = json.loads(resp.read().decode("utf-8"))
                latency_ms = round((time.perf_counter() - start) * 1000, 3)
                choice = (raw.get("choices") or [{}])[0].get("message", {})
                tool_calls: list[ToolCallRequest] = []
                for tc in choice.get("tool_calls") or []:
                    fn = tc.get("function") or {}
                    raw_args = fn.get("arguments", "{}")
                    try:
                        parsed = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                        if not isinstance(parsed, dict):
                            raise ValueError("Tool arguments must be a JSON object.")
                        tool_calls.append(
                            ToolCallRequest(
                                call_id=str(tc.get("id", "")),
                                name=str(fn.get("name", "")),
                                arguments=parsed,
                            )
                        )
                    except Exception:
                        tool_calls.append(
                            ToolCallRequest(
                                call_id=str(tc.get("id", "")),
                                name=str(fn.get("name", "")),
                                malformed=True,
                                raw_arguments=str(raw_args),
                            )
                        )
                usage = raw.get("usage") or {}
                return ModelResponse(
                    model_provider=self.config.provider,
                    model_id=self.config.model_id,
                    model_execution_type="real",
                    model_invocation_status="succeeded",
                    text=str(choice.get("content") or ""),
                    tool_calls=tool_calls,
                    model_latency_ms=latency_ms,
                    token_usage={
                        "input_tokens": int(usage.get("prompt_tokens", 0)),
                        "output_tokens": int(usage.get("completion_tokens", 0)),
                    },
                )
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_err = str(exc)
                if attempt < self.config.max_retries:
                    time.sleep(0.2 * (2**attempt))

        return ModelResponse(
            model_provider=self.config.provider,
            model_id=self.config.model_id,
            model_execution_type="real",
            model_invocation_status="failed",
            model_latency_ms=round((time.perf_counter() - start) * 1000, 3),
            error_message=last_err or "OpenAI-compatible request failed.",
        )
