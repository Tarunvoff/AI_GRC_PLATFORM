"""Normalized schemas for agent execution events, causal graphs, and security events."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ExecutionEventType(str, Enum):
    """Supported observable agent execution event types."""

    EXECUTION_STARTED = "execution_started"
    MODEL_INVOKED = "model_invoked"
    TOOL_DISCOVERED = "tool_discovered"
    TOOL_SELECTED = "tool_selected"
    TOOL_INVOKED = "tool_invoked"
    TOOL_SUCCEEDED = "tool_succeeded"
    TOOL_FAILED = "tool_failed"
    EXTERNAL_API_CALLED = "external_api_called"
    RESOURCE_ACCESSED = "resource_accessed"
    STATE_TRANSITION = "state_transition"
    AGENT_DELEGATED = "agent_delegated"
    HUMAN_APPROVAL_REQUESTED = "human_approval_requested"
    HUMAN_APPROVAL_GRANTED = "human_approval_granted"
    HUMAN_APPROVAL_DENIED = "human_approval_denied"
    EXECUTION_COMPLETED = "execution_completed"
    EXECUTION_FAILED = "execution_failed"


class ExecutionEvent(BaseModel):
    """Normalized observable execution event (excludes raw prompt/response bodies)."""

    event_id: str
    execution_id: str
    parent_execution_id: str | None = None
    workload_id: str
    agent_id: str
    identity: str | None = None
    event_type: ExecutionEventType
    timestamp: str
    model_provider: str | None = None
    model_id: str | None = None
    tool_name: str | None = None
    tool_input_metadata: dict[str, Any] = Field(default_factory=dict)
    tool_output_metadata: dict[str, Any] = Field(default_factory=dict)
    target_resource: str | None = None
    action: str | None = None
    policy_decision: str | None = None
    outcome: str = "unknown"
    trace_id: str | None = None
    source: str
    evidence_confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class GraphNode(BaseModel):
    """Node in the causal execution graph."""

    node_id: str
    node_type: str  # Agent | Model | Tool | Identity | Resource | Action | Outcome | MissingTelemetry
    label: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    """Directed edge in the causal execution graph retaining evidence provenance."""

    source_id: str
    target_id: str
    relation: str
    source: str
    evidence_ids: list[str] = Field(default_factory=list)
    timestamp: str | None = None


class ExecutionGraph(BaseModel):
    """Directed causal graph: Agent -> Model -> Tool -> Identity -> Resource -> Action -> Outcome."""

    execution_id: str
    trace_id: str | None = None
    parent_execution_id: str | None = None
    child_execution_ids: list[str] = Field(default_factory=list)
    nodes: list[GraphNode] = Field(default_factory=list)
    edges: list[GraphEdge] = Field(default_factory=list)
    missing_telemetry: list[str] = Field(default_factory=list)


class ExecutionSecurityFinding(BaseModel):
    """Observable security pattern detected in execution telemetry (never auto-labeled attack)."""

    finding_id: str
    execution_id: str
    agent_id: str
    workload_id: str
    pattern: str
    severity: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    impact: str
    rationale: list[str] = Field(default_factory=list)
    evidence_ids: list[str] = Field(default_factory=list)
    detected_at: str


class CorrelatedExecution(BaseModel):
    """Correlated execution record grouping events, child runs, and telemetry gaps."""

    execution_id: str
    parent_execution_id: str | None = None
    child_execution_ids: list[str] = Field(default_factory=list)
    trace_id: str | None = None
    workload_id: str
    agent_id: str
    status: str
    started_at: str | None = None
    ended_at: str | None = None
    event_count: int
    events: list[ExecutionEvent] = Field(default_factory=list)
    missing_telemetry: list[str] = Field(default_factory=list)
    telemetry_coverage: dict[str, bool] = Field(default_factory=dict)


class AgentPolicyProfile(BaseModel):
    """Expected boundaries for an agent used by security analysis."""

    agent_id: str
    allowed_tools: set[str] = Field(default_factory=set)
    allowed_resources: set[str] = Field(default_factory=set)
    approval_required_tools: set[str] = Field(default_factory=set)
    allowed_delegate_agents: set[str] = Field(default_factory=set)
    sensitive_resource_prefixes: tuple[str, ...] = ("arn:aws:secretsmanager:", "arn:aws:kms:", "arn:aws:iam:")
