"""Ingests Phase 2 evidence and structured telemetry into normalized ExecutionEvents."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from backend.intelligence.schemas.classification import (
    ClassifiedWorkload,
    WorkloadClassification,
)
from backend.intelligence.schemas.evidence import EvidenceItem, EvidenceSource
from backend.observability.schemas import ExecutionEvent, ExecutionEventType


def _event_id(seed: str) -> str:
    return f"evt-{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:16]}"


class ExecutionIngestor:
    """Converts Phase 2 evidence or structured log payloads into ExecutionEvents."""

    def from_classified_workloads(
        self, workloads: list[ClassifiedWorkload]
    ) -> list[ExecutionEvent]:
        """Derive observable ExecutionEvents from confirmed/suspected AI workloads."""
        events: list[ExecutionEvent] = []

        for wl in workloads:
            if wl.classification not in {
                WorkloadClassification.CONFIRMED_AI_AGENT,
                WorkloadClassification.SUSPECTED_AI_AGENT,
                WorkloadClassification.CONFIRMED_AI_APPLICATION,
            }:
                continue

            exec_id = f"obs-{wl.workload_id}"
            for ev in wl.supporting_evidence:
                mapped_type = self._map_signal_to_event_type(ev)
                if mapped_type is None:
                    continue

                events.append(
                    ExecutionEvent(
                        event_id=_event_id(f"{exec_id}|{ev.evidence_id}"),
                        execution_id=exec_id,
                        workload_id=wl.workload_id,
                        agent_id=wl.workload_name,
                        event_type=mapped_type,
                        timestamp=ev.observed_at,
                        model_provider=self._infer_provider(ev),
                        tool_name=self._extract_tool_name(ev)
                        if mapped_type == ExecutionEventType.TOOL_INVOKED
                        else None,
                        target_resource=ev.resource_id,
                        action=ev.signal_type,
                        outcome="observed",
                        source=ev.source.value,
                        evidence_confidence=0.85
                        if ev.source == EvidenceSource.APPLICATION_TELEMETRY
                        else 0.75,
                    )
                )

        return events

    def from_raw_log_records(
        self, records: list[dict[str, Any]]
    ) -> list[ExecutionEvent]:
        """Validate and normalize structured JSON execution log records."""
        normalized: list[ExecutionEvent] = []
        for idx, rec in enumerate(records):
            if "event_id" not in rec:
                rec = {
                    **rec,
                    "event_id": _event_id(
                        f"{rec.get('execution_id', 'ex')}|{rec.get('event_type', '')}|{rec.get('timestamp', '')}|{idx}"
                    ),
                }
            normalized.append(ExecutionEvent.model_validate(rec))
        return normalized

    _GENERIC_TOOL_KEYWORDS = frozenset(
        {
            "tool_use",
            "tool_calls",
            "function_call",
            "select_tool",
            "tool_selected",
            "delegate_to",
            "agent_handoff",
            "tool_error",
            "tool_failed",
            "human_approval",
            "approval_required",
        }
    )
    _TOOL_NAME_RE = re.compile(r'"tool_name"\s*:\s*"([a-zA-Z0-9_.-]+)"')

    @classmethod
    def _extract_tool_name(cls, ev: EvidenceItem) -> str | None:
        """Extract the real tool name instead of generic regex keywords like 'tool_selected'."""
        explicit = ev.details.get("tool_name") or ev.details.get("tool")
        if explicit and str(explicit).lower() not in cls._GENERIC_TOOL_KEYWORDS:
            return str(explicit)
        for text in (str(ev.details.get("sample_message") or ""), str(ev.summary or "")):
            m = cls._TOOL_NAME_RE.search(text)
            if m and m.group(1).lower() not in cls._GENERIC_TOOL_KEYWORDS:
                return m.group(1)
        ind = ev.details.get("matched_indicator")
        if ind and str(ind).lower() not in cls._GENERIC_TOOL_KEYWORDS:
            return str(ind)
        return "unspecified_tool"

    @staticmethod
    def _map_signal_to_event_type(ev: EvidenceItem) -> ExecutionEventType | None:
        sig = ev.signal_type
        if sig in {
            "bedrock_invocation_log",
            "sagemaker_invocation_log",
            "cloudtrail_bedrock_invoke",
            "cloudtrail_sagemaker_invoke",
        }:
            return ExecutionEventType.MODEL_INVOKED
        if sig == "ai_provider_sdk_log":
            return ExecutionEventType.EXTERNAL_API_CALLED
        if sig in {"mcp_tool_event", "agent_tool_execution_log", "bedrock_agent_action_groups"}:
            return ExecutionEventType.TOOL_INVOKED
        if sig == "agent_framework_log":
            return ExecutionEventType.STATE_TRANSITION
        return None

    @staticmethod
    def _infer_provider(ev: EvidenceItem) -> str | None:
        sig = ev.signal_type
        if "bedrock" in sig:
            return "bedrock"
        if "sagemaker" in sig:
            return "sagemaker"
        indicator = str(ev.details.get("matched_indicator", "")).lower()
        for name in ("openai", "anthropic", "ollama", "cohere", "mistral", "groq"):
            if name in indicator:
                return name
        return None
