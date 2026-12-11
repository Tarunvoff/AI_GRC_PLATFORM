"""Base interfaces and schemas for provider-independent LLM adapters."""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolDefinition:
    """JSON-schema tool definition exposed to the LLM."""

    name: str
    description: str
    parameters: dict[str, Any]


@dataclass
class ToolCallRequest:
    """Structured tool call proposed by an LLM."""

    call_id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    malformed: bool = False
    raw_arguments: str | None = None


@dataclass
class ModelResponse:
    """Normalized response from any model adapter (simulated or real)."""

    model_provider: str
    model_id: str
    model_execution_type: str  # simulated | real
    model_invocation_status: str  # succeeded | failed
    text: str = ""
    tool_calls: list[ToolCallRequest] = field(default_factory=list)
    model_latency_ms: float = 0.0
    token_usage: dict[str, int] = field(default_factory=dict)
    error_message: str | None = None


@dataclass
class ModelConfig:
    """Environment-driven model configuration (never hardcodes API keys)."""

    provider: str = field(default_factory=lambda: os.getenv("MODEL_PROVIDER", "deterministic"))
    model_id: str = field(default_factory=lambda: os.getenv("MODEL_ID", "deterministic-agent-planner-v1"))
    base_url: str | None = field(default_factory=lambda: os.getenv("MODEL_BASE_URL"))
    timeout_seconds: float = field(default_factory=lambda: float(os.getenv("MODEL_TIMEOUT_SECONDS", "15")))
    max_tokens: int = field(default_factory=lambda: int(os.getenv("MODEL_MAX_TOKENS", "512")))
    temperature: float = field(default_factory=lambda: float(os.getenv("MODEL_TEMPERATURE", "0.0")))
    max_retries: int = field(default_factory=lambda: int(os.getenv("MODEL_MAX_RETRIES", "2")))


class BaseModelAdapter(ABC):
    """Abstract provider-independent model adapter."""

    def __init__(self, config: ModelConfig) -> None:
        self.config = config

    @abstractmethod
    def invoke(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[ToolDefinition],
        system_prompt: str,
    ) -> ModelResponse:
        """Send messages + tool definitions and return a normalized ModelResponse."""
