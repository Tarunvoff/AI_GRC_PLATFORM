"""Detects observable AI agent behaviours from collected evidence items."""

from __future__ import annotations

import re

from backend.intelligence.schemas.evidence import EvidenceItem
from backend.intelligence.schemas.workload import AgentBehaviourType, ObservedBehaviour

_SIGNAL_TO_BEHAVIOURS: dict[str, tuple[AgentBehaviourType, ...]] = {
    "bedrock_invocation_log": (AgentBehaviourType.MODEL_INVOCATION,),
    "sagemaker_invocation_log": (AgentBehaviourType.MODEL_INVOCATION,),
    "ai_provider_sdk_log": (AgentBehaviourType.MODEL_INVOCATION, AgentBehaviourType.EXTERNAL_API_ACCESS),
    "cloudtrail_bedrock_invoke": (AgentBehaviourType.MODEL_INVOCATION,),
    "cloudtrail_sagemaker_invoke": (AgentBehaviourType.MODEL_INVOCATION,),
    "sagemaker_resource": (AgentBehaviourType.MODEL_INVOCATION,),
    "bedrock_provisioned_throughput": (AgentBehaviourType.MODEL_INVOCATION,),
    "bedrock_agent_resource": (
        AgentBehaviourType.MODEL_INVOCATION,
        AgentBehaviourType.MULTI_STEP_EXECUTION,
    ),
    "bedrock_agent_action_groups": (
        AgentBehaviourType.TOOL_DISCOVERY,
        AgentBehaviourType.TOOL_INVOCATION,
    ),
    "agent_framework_log": (
        AgentBehaviourType.MULTI_STEP_EXECUTION,
        AgentBehaviourType.STATE_TRANSITIONS,
    ),
    "mcp_tool_event": (
        AgentBehaviourType.TOOL_DISCOVERY,
        AgentBehaviourType.TOOL_INVOCATION,
    ),
    "agent_tool_execution_log": (
        AgentBehaviourType.TOOL_SELECTION,
        AgentBehaviourType.TOOL_INVOCATION,
    ),
}

_DETAIL_PATTERNS: tuple[tuple[AgentBehaviourType, re.Pattern[str], str], ...] = (
    (
        AgentBehaviourType.DELEGATION_BETWEEN_AGENTS,
        re.compile(r"\b(delegate_to|agent_handoff|subagent|handoff)\b", re.I),
        "Observed delegation or handoff between agents.",
    ),
    (
        AgentBehaviourType.STATE_TRANSITIONS,
        re.compile(r"\b(StateGraph|state_transition|checkpoint|langgraph)\b", re.I),
        "Observed stateful multi-step graph or state transition.",
    ),
    (
        AgentBehaviourType.DATA_ACCESS,
        re.compile(r"\b(s3:GetObject|dynamodb:GetItem|vector_search|rag_retrieve|query_kb)\b", re.I),
        "Observed external data or knowledge-base retrieval.",
    ),
    (
        AgentBehaviourType.EXTERNAL_SYSTEM_MODIFICATION,
        re.compile(r"\b(tools/call|actionGroup|write_file|put_item|send_email|create_ticket)\b", re.I),
        "Observed tool or action-group invocation capable of modifying external systems.",
    ),
    (
        AgentBehaviourType.FAILED_TOOL_EXECUTION,
        re.compile(r"\b(tool_error|tool_failed|tool_execution_failed|ToolException)\b", re.I),
        "Observed failed tool execution during agent run.",
    ),
    (
        AgentBehaviourType.HUMAN_APPROVAL,
        re.compile(r"\b(human_approval|approval_required|awaiting_approval|hitl_approved)\b", re.I),
        "Observed human-in-the-loop approval gate.",
    ),
)


class AgentDetector:
    """Identifies observable agentic behaviours without reconstructing chain-of-thought."""

    def detect_behaviours(self, evidence_items: list[EvidenceItem]) -> list[ObservedBehaviour]:
        """Map evidence items into deduplicated ObservedBehaviour records."""
        grouped: dict[AgentBehaviourType, list[EvidenceItem]] = {}

        for item in evidence_items:
            mapped = _SIGNAL_TO_BEHAVIOURS.get(item.signal_type, ())
            for behaviour in mapped:
                grouped.setdefault(behaviour, []).append(item)

            searchable = f"{item.summary} {item.details.get('matched_indicator', '')}"
            for behaviour, pattern, _desc in _DETAIL_PATTERNS:
                if pattern.search(searchable):
                    grouped.setdefault(behaviour, []).append(item)

        behaviours: list[ObservedBehaviour] = []
        for behaviour, items in grouped.items():
            latest_ts = max(i.observed_at for i in items)
            behaviours.append(
                ObservedBehaviour(
                    behaviour=behaviour,
                    evidence_ids=[i.evidence_id for i in items],
                    description=f"Observed {behaviour.value.replace('_', ' ')} across {len(items)} evidence item(s).",
                    observed_at=latest_ts,
                )
            )

        return sorted(behaviours, key=lambda b: b.behaviour.value)

    @staticmethod
    def has_agentic_evidence(behaviours: list[ObservedBehaviour]) -> bool:
        """Return True only when orchestration, tool use, state, or delegation is observed."""
        agentic_types = {
            AgentBehaviourType.TOOL_DISCOVERY,
            AgentBehaviourType.TOOL_SELECTION,
            AgentBehaviourType.TOOL_INVOCATION,
            AgentBehaviourType.STATE_TRANSITIONS,
            AgentBehaviourType.MULTI_STEP_EXECUTION,
            AgentBehaviourType.DELEGATION_BETWEEN_AGENTS,
            AgentBehaviourType.EXTERNAL_SYSTEM_MODIFICATION,
            AgentBehaviourType.FAILED_TOOL_EXECUTION,
            AgentBehaviourType.HUMAN_APPROVAL,
        }
        return any(b.behaviour in agentic_types for b in behaviours)
