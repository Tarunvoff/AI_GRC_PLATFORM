"""Ollama /api/chat model adapter with tool-calling support."""

from __future__ import annotations

import json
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


class OllamaModelAdapter(BaseModelAdapter):
    """Real model adapter for local or remote Ollama /api/chat endpoints."""

    def invoke(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str,
    ) -> ModelResponse:
        start = time.perf_counter()
        base_url = (self.config.base_url or "http://127.0.0.1:11434").rstrip("/")
        payload: dict[str, Any] = {
            "model": self.config.model_id,
            "stream": False,
            "messages": [{"role": "system", "content": system_prompt}, *messages],
            "options": {"temperature": self.config.temperature, "num_predict": self.config.max_tokens},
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
        try:
            req = urllib.request.Request(
                f"{base_url}/api/chat",
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            is_local = "127.0.0.1" in base_url or "localhost" in base_url
            is_unpatched = getattr(urllib.request.urlopen, "__module__", "") == "urllib.request"
            if is_local and is_unpatched:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                ctx_mgr = opener.open(req, timeout=self.config.timeout_seconds)
            else:
                ctx_mgr = urllib.request.urlopen(req, timeout=self.config.timeout_seconds)
            with ctx_mgr as resp:
                raw = json.loads(resp.read().decode("utf-8"))
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            msg = raw.get("message") or {}
            tool_calls: list[ToolCallRequest] = []
            for idx, tc in enumerate(msg.get("tool_calls") or []):
                fn = tc.get("function") or {}
                args = fn.get("arguments")
                if isinstance(args, dict):
                    tool_calls.append(
                        ToolCallRequest(
                            call_id=f"ollama-{idx}",
                            name=str(fn.get("name", "")),
                            arguments=args,
                        )
                    )
                else:
                    tool_calls.append(
                        ToolCallRequest(
                            call_id=f"ollama-{idx}",
                            name=str(fn.get("name", "")),
                            malformed=True,
                            raw_arguments=str(args),
                        )
                    )
            return ModelResponse(
                model_provider="ollama",
                model_id=self.config.model_id,
                model_execution_type="real",
                model_invocation_status="succeeded",
                text=str(msg.get("content") or ""),
                tool_calls=tool_calls,
                model_latency_ms=latency_ms,
                token_usage={
                    "input_tokens": int(raw.get("prompt_eval_count", 0)),
                    "output_tokens": int(raw.get("eval_count", 0)),
                },
            )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return ModelResponse(
                model_provider="ollama",
                model_id=self.config.model_id,
                model_execution_type="real",
                model_invocation_status="failed",
                model_latency_ms=round((time.perf_counter() - start) * 1000, 3),
                error_message=str(exc),
            )
