"""Provider-independent LLM adapter package for Milestone 11."""

from lab.models.base import (
    BaseModelAdapter,
    ModelConfig,
    ModelResponse,
    ToolCallRequest,
    ToolDefinition,
)
from lab.models.factory import create_model_adapter

__all__ = [
    "BaseModelAdapter",
    "ModelConfig",
    "ModelResponse",
    "ToolCallRequest",
    "ToolDefinition",
    "create_model_adapter",
]
