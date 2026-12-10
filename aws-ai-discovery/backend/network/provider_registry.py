"""Versioned AI provider-domain intelligence registry and destination classifier."""

from __future__ import annotations

import fnmatch
import hashlib
from typing import Iterable

from backend.discovery.normalizer import utc_now_iso
from backend.network.schemas import (
    AIProviderEntry,
    DestinationClassification,
    NetworkDestination,
    NetworkObservation,
)

REGISTRY_VERSION = "1.0.0"

_DEFAULT_PROVIDERS: tuple[dict[str, object], ...] = (
    {
        "provider_id": "aws-bedrock",
        "provider_name": "AWS Bedrock",
        "domain_patterns": ["bedrock-runtime.*.amazonaws.com", "bedrock-agent-runtime.*.amazonaws.com"],
        "endpoint_patterns": ["/model/*/invoke", "/model/*/converse", "/agents/*/invoke"],
        "service_category": "managed_llm_platform",
        "intelligence_source": "aws_service_endpoints_v1",
        "confidence_level": 0.90,
    },
    {
        "provider_id": "aws-sagemaker",
        "provider_name": "Amazon SageMaker",
        "domain_patterns": ["runtime.sagemaker.*.amazonaws.com"],
        "endpoint_patterns": ["/endpoints/*/invocations"],
        "service_category": "managed_ml_inference",
        "intelligence_source": "aws_service_endpoints_v1",
        "confidence_level": 0.90,
    },
    {
        "provider_id": "openai",
        "provider_name": "OpenAI",
        "domain_patterns": ["api.openai.com"],
        "endpoint_patterns": ["/v1/chat/completions", "/v1/responses", "/v1/embeddings"],
        "service_category": "external_llm_api",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "anthropic",
        "provider_name": "Anthropic",
        "domain_patterns": ["api.anthropic.com"],
        "endpoint_patterns": ["/v1/messages"],
        "service_category": "external_llm_api",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "google-gemini",
        "provider_name": "Google Gemini",
        "domain_patterns": ["generativelanguage.googleapis.com", "*-aiplatform.googleapis.com"],
        "endpoint_patterns": ["/v1beta/models/*:generateContent"],
        "service_category": "external_llm_api",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "azure-openai",
        "provider_name": "Azure OpenAI",
        "domain_patterns": ["*.openai.azure.com"],
        "endpoint_patterns": ["/openai/deployments/*/chat/completions"],
        "service_category": "external_llm_api",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "cohere",
        "provider_name": "Cohere",
        "domain_patterns": ["api.cohere.ai", "api.cohere.com"],
        "endpoint_patterns": ["/v1/chat", "/v2/chat"],
        "service_category": "external_llm_api",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.85,
    },
    {
        "provider_id": "huggingface",
        "provider_name": "Hugging Face",
        "domain_patterns": ["api-inference.huggingface.co", "router.huggingface.co"],
        "endpoint_patterns": ["/models/*"],
        "service_category": "model_hub_inference",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.80,
    },
    {
        "provider_id": "replicate",
        "provider_name": "Replicate",
        "domain_patterns": ["api.replicate.com"],
        "endpoint_patterns": ["/v1/predictions"],
        "service_category": "external_llm_api",
        "intelligence_source": "curated_ai_providers_v1",
        "confidence_level": 0.85,
    },
)

_GENERIC_CLOUD_SUFFIXES = (".amazonaws.com", ".googleapis.com", ".azure.com", ".cloudfront.net")


class AIProviderRegistry:
    """Versioned, auditable registry for AI service provider domain intelligence."""

    def __init__(self, custom_entries: list[AIProviderEntry] | None = None) -> None:
        self.version = REGISTRY_VERSION
        self.last_refreshed = utc_now_iso()
        self._entries: dict[str, AIProviderEntry] = {}
        self._load_defaults()
        if custom_entries:
            for entry in custom_entries:
                self.register_custom_provider(entry)

    def _load_defaults(self) -> None:
        now = utc_now_iso()
        for raw in _DEFAULT_PROVIDERS:
            entry = AIProviderEntry(
                provider_id=str(raw["provider_id"]),
                provider_name=str(raw["provider_name"]),
                domain_patterns=list(raw["domain_patterns"]),  # type: ignore[arg-type]
                endpoint_patterns=list(raw["endpoint_patterns"]),  # type: ignore[arg-type]
                service_category=str(raw["service_category"]),
                intelligence_source=str(raw["intelligence_source"]),
                last_updated=now,
                confidence_level=float(raw["confidence_level"]),  # type: ignore[arg-type]
                is_custom=False,
            )
            self._entries[entry.provider_id] = entry

    def list_providers(self) -> list[AIProviderEntry]:
        return list(self._entries.values())

    def register_custom_provider(self, entry: AIProviderEntry) -> None:
        entry.is_custom = True
        entry.last_updated = utc_now_iso()
        self._entries[entry.provider_id] = entry

    def refresh_local(self) -> str:
        """Refresh local intelligence timestamps without mutating AWS infrastructure."""
        self.last_refreshed = utc_now_iso()
        return self.last_refreshed

    def match_domain(self, domain: str) -> AIProviderEntry | None:
        clean = domain.strip().lower().rstrip(".")
        for entry in self._entries.values():
            for pattern in entry.domain_patterns:
                if fnmatch.fnmatch(clean, pattern.lower()):
                    return entry
        return None

    def classify_destination(
        self,
        destination: str,
        observations: Iterable[NetworkObservation],
        *,
        has_app_or_audit_corroboration: bool = False,
    ) -> NetworkDestination:
        """Classify a destination strictly from observed network + corroborating evidence."""
        obs_list = list(observations)
        clean = destination.strip().lower().rstrip(".")
        dest_id = f"dest-{hashlib.sha256(clean.encode('utf-8')).hexdigest()[:14]}"

        total_bytes = sum(o.bytes_transferred or 0 for o in obs_list)
        conn_count = len(obs_list)
        sources = sorted({o.source_type for o in obs_list})
        timestamps = [
            t for o in obs_list for t in (o.start_time, o.end_time) if t is not None
        ]
        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None

        matched = self.match_domain(clean)
        if matched is not None:
            if has_app_or_audit_corroboration:
                return NetworkDestination(
                    destination_id=dest_id,
                    destination=clean,
                    classification=DestinationClassification.CONFIRMED_AI_ENDPOINT,
                    provider_name=matched.provider_name,
                    service_category=matched.service_category,
                    confidence=min(0.95, matched.confidence_level + 0.05),
                    total_bytes=total_bytes,
                    connection_count=conn_count,
                    evidence_sources=sources,
                    rationale=[
                        f"Matched AI provider '{matched.provider_name}' domain pattern with application/audit corroboration."
                    ],
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            return NetworkDestination(
                destination_id=dest_id,
                destination=clean,
                classification=DestinationClassification.SUSPECTED_AI_ENDPOINT,
                provider_name=matched.provider_name,
                service_category=matched.service_category,
                confidence=0.45,
                total_bytes=total_bytes,
                connection_count=conn_count,
                evidence_sources=sources,
                rationale=[
                    f"Domain matches '{matched.provider_name}', but DNS/network metadata alone cannot confirm model invocation."
                ],
                first_seen=first_seen,
                last_seen=last_seen,
            )

        if any(clean.endswith(sfx) for sfx in _GENERIC_CLOUD_SUFFIXES):
            return NetworkDestination(
                destination_id=dest_id,
                destination=clean,
                classification=DestinationClassification.GENERAL_CLOUD_ENDPOINT,
                confidence=0.25,
                total_bytes=total_bytes,
                connection_count=conn_count,
                evidence_sources=sources,
                rationale=[
                    "Generic cloud provider domain; non-AI cloud service unless corroborated by application/audit evidence."
                ],
                first_seen=first_seen,
                last_seen=last_seen,
            )

        return NetworkDestination(
            destination_id=dest_id,
            destination=clean,
            classification=DestinationClassification.UNKNOWN_ENDPOINT,
            confidence=0.15,
            total_bytes=total_bytes,
            connection_count=conn_count,
            evidence_sources=sources,
            rationale=[
                "Destination does not match any known AI provider or cloud domain; IP/domain ownership is unattributed."
            ],
            first_seen=first_seen,
            last_seen=last_seen,
        )
