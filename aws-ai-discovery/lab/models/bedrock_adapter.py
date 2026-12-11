"""Amazon Bedrock Runtime adapter using Converse API with toolConfig."""

from __future__ import annotations

import time
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

from lab.models.base import (
    BaseModelAdapter,
    ModelConfig,
    ModelResponse,
    ToolCallRequest,
    ToolDefinition,
)


class BedrockModelAdapter(BaseModelAdapter):
    """Real model adapter for Amazon Bedrock Runtime Converse API."""

    def __init__(self, config: ModelConfig, *, region_name: str = "ap-south-1") -> None:
        super().__init__(config)
        self.region_name = region_name
        self._client = boto3.client(
            "bedrock-runtime",
            region_name=region_name,
            config=Config(
                read_timeout=int(config.timeout_seconds),
                connect_timeout=5,
                retries={"max_attempts": config.max_retries, "mode": "standard"},
            ),
        )

    def invoke(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str,
    ) -> ModelResponse:
        start = time.perf_counter()
        bedrock_msgs = [
            {"role": m["role"], "content": [{"text": str(m.get("content", ""))}]}
            for m in messages
            if m.get("role") in {"user", "assistant"}
        ]
        tool_config = {
            "tools": [
                {
                    "toolSpec": {
                        "name": t.name,
                        "description": t.description,
                        "inputSchema": {"json": t.parameters},
                    }
                }
                for t in tools
            ]
        }

        try:
            kwargs: dict[str, Any] = {
                "modelId": self.config.model_id,
                "messages": bedrock_msgs,
                "system": [{"text": system_prompt}],
                "inferenceConfig": {
                    "maxTokens": self.config.max_tokens,
                    "temperature": self.config.temperature,
                },
            }
            if tools:
                kwargs["toolConfig"] = tool_config

            resp = self._client.converse(**kwargs)
            latency_ms = round((time.perf_counter() - start) * 1000, 3)

            content_blocks = (resp.get("output") or {}).get("message", {}).get("content", [])
            texts: list[str] = []
            tool_calls: list[ToolCallRequest] = []
            for block in content_blocks:
                if "text" in block:
                    texts.append(str(block["text"]))
                elif "toolUse" in block:
                    tu = block["toolUse"]
                    raw_input = tu.get("input")
                    if isinstance(raw_input, dict):
                        tool_calls.append(
                            ToolCallRequest(
                                call_id=str(tu.get("toolUseId", "")),
                                name=str(tu.get("name", "")),
                                arguments=raw_input,
                            )
                        )
                    else:
                        tool_calls.append(
                            ToolCallRequest(
                                call_id=str(tu.get("toolUseId", "")),
                                name=str(tu.get("name", "")),
                                malformed=True,
                                raw_arguments=str(raw_input),
                            )
                        )

            usage = resp.get("usage") or {}
            return ModelResponse(
                model_provider="bedrock",
                model_id=self.config.model_id,
                model_execution_type="real",
                model_invocation_status="succeeded",
                text="\n".join(texts),
                tool_calls=tool_calls,
                model_latency_ms=latency_ms,
                token_usage={
                    "input_tokens": int(usage.get("inputTokens", 0)),
                    "output_tokens": int(usage.get("outputTokens", 0)),
                },
            )
        except (ClientError, BotoCoreError) as exc:
            latency_ms = round((time.perf_counter() - start) * 1000, 3)
            return ModelResponse(
                model_provider="bedrock",
                model_id=self.config.model_id,
                model_execution_type="real",
                model_invocation_status="failed",
                model_latency_ms=latency_ms,
                error_message=str(exc),
            )
