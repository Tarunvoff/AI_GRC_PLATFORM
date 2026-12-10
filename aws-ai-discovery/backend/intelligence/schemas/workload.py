"""Schemas for candidate AI workloads and observable agent behaviours."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class AgentBehaviourType(str, Enum):
    """Observable behaviours associated with AI applications and agents."""

    MODEL_INVOCATION = "model_invocation"
    TOOL_DISCOVERY = "tool_discovery"
    TOOL_SELECTION = "tool_selection"
    TOOL_INVOCATION = "tool_invocation"
    EXTERNAL_API_ACCESS = "external_api_access"
    DATA_ACCESS = "data_access"
    STATE_TRANSITIONS = "state_transitions"
    MULTI_STEP_EXECUTION = "multi_step_execution"
    DELEGATION_BETWEEN_AGENTS = "delegation_between_agents"
    EXTERNAL_SYSTEM_MODIFICATION = "external_system_modification"
    FAILED_TOOL_EXECUTION = "failed_tool_execution"
    HUMAN_APPROVAL = "human_approval"


class ObservedBehaviour(BaseModel):
    """An observable runtime or configuration behaviour detected for a workload."""

    behaviour: AgentBehaviourType
    evidence_ids: list[str] = Field(default_factory=list)
    description: str
    observed_at: str


class WorkloadCandidate(BaseModel):
    """Represents a logical AWS workload correlated across discovered resources."""

    workload_id: str
    workload_name: str
    primary_resource_id: str
    primary_service: str
    region: str
    account_id: str
    associated_resource_ids: list[str] = Field(default_factory=list)
    execution_role_arn: str | None = None
    log_group_names: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
