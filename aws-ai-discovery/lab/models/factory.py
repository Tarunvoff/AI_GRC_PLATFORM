"""Factory for creating provider-independent model adapters."""

from __future__ import annotations

from lab.models.base import BaseModelAdapter, ModelConfig
from lab.models.bedrock_adapter import BedrockModelAdapter
from lab.models.deterministic_adapter import DeterministicModelAdapter
from lab.models.ollama_adapter import OllamaModelAdapter
from lab.models.openai_compatible_adapter import OpenAICompatibleAdapter


def create_model_adapter(config: ModelConfig | None = None) -> BaseModelAdapter:
    """Instantiate the configured model adapter without silent real->simulated fallback."""
    cfg = config or ModelConfig()
    provider = cfg.provider.strip().lower()

    if provider in {"deterministic", "local_planner", "simulated"}:
        return DeterministicModelAdapter(cfg)
    if provider == "bedrock":
        return BedrockModelAdapter(cfg)
    if provider in {"openai", "openai_compatible"}:
        return OpenAICompatibleAdapter(cfg)
    if provider == "ollama":
        return OllamaModelAdapter(cfg)

    raise ValueError(f"Unsupported MODEL_PROVIDER: {cfg.provider}")
