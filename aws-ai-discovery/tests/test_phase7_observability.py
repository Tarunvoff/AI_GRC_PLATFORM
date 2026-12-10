"""Phase 7: Synthetic multi-agent execution observability, causal graph, and security tests."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.observability.correlator import ExecutionCorrelator
from backend.observability.graph_builder import ExecutionGraphBuilder
from backend.observability.schemas import (
    AgentPolicyProfile,
    ExecutionEvent,
    ExecutionEventType,
)
from backend.observability.security_analyzer import ExecutionSecurityAnalyzer


def _ev(
    event_id: str,
    execution_id: str,
    event_type: ExecutionEventType,
    timestamp: str,
    *,
    agent_id: str = "agent-alpha",
    workload_id: str = "wl-1",
    trace_id: str | None = "trace-1",
    parent_execution_id: str | None = None,
    identity: str | None = "arn:aws:iam::123456789012:role/agent-role",
    model_provider: str | None = None,
    model_id: str | None = None,
    tool_name: str | None = None,
    target_resource: str | None = None,
    action: str | None = None,
    policy_decision: str | None = None,
    outcome: str = "success",
    source: str = "application_telemetry",
    tool_output_metadata: dict | None = None,
) -> ExecutionEvent:
    return ExecutionEvent(
        event_id=event_id,
        execution_id=execution_id,
        parent_execution_id=parent_execution_id,
        workload_id=workload_id,
        agent_id=agent_id,
        identity=identity,
        event_type=event_type,
        timestamp=timestamp,
        model_provider=model_provider,
        model_id=model_id,
        tool_name=tool_name,
        target_resource=target_resource,
        action=action,
        policy_decision=policy_decision,
        outcome=outcome,
        trace_id=trace_id,
        source=source,
        tool_output_metadata=tool_output_metadata or {},
    )


def test_normal_and_multi_tool_execution_and_graph_provenance() -> None:
    events = [
        _ev("e1", "exec-1", ExecutionEventType.EXECUTION_STARTED, "2026-12-11T01:00:00Z"),
        _ev("e2", "exec-1", ExecutionEventType.MODEL_INVOKED, "2026-12-11T01:00:01Z", model_provider="bedrock", model_id="amazon.nova-pro-v1:0"),
        _ev("e3", "exec-1", ExecutionEventType.TOOL_SELECTED, "2026-12-11T01:00:02Z", tool_name="search_kb"),
        _ev("e4", "exec-1", ExecutionEventType.TOOL_INVOKED, "2026-12-11T01:00:03Z", tool_name="search_kb", target_resource="arn:aws:s3:::kb-bucket", action="s3:GetObject"),
        _ev("e5", "exec-1", ExecutionEventType.TOOL_SUCCEEDED, "2026-12-11T01:00:04Z", tool_name="search_kb"),
        _ev("e6", "exec-1", ExecutionEventType.TOOL_INVOKED, "2026-12-11T01:00:05Z", tool_name="summarize_doc"),
        _ev("e7", "exec-1", ExecutionEventType.TOOL_SUCCEEDED, "2026-12-11T01:00:06Z", tool_name="summarize_doc"),
        _ev("e8", "exec-1", ExecutionEventType.EXECUTION_COMPLETED, "2026-12-11T01:00:07Z"),
    ]
    correlated = ExecutionCorrelator().correlate(events)
    assert len(correlated) == 1
    ex = correlated[0]
    assert ex.status == "completed"
    assert ex.missing_telemetry == []

    graph = ExecutionGraphBuilder().build(ex)
    node_types = {n.node_type for n in graph.nodes}
    assert {"Agent", "Model", "Tool", "Identity", "Resource", "Action", "Outcome"}.issubset(node_types)
    assert all(edge.source and edge.evidence_ids for edge in graph.edges)


def test_failed_tool_delegation_and_human_approval() -> None:
    events = [
        _ev("e1", "exec-parent", ExecutionEventType.EXECUTION_STARTED, "2026-12-11T01:00:00Z"),
        _ev("e2", "exec-parent", ExecutionEventType.HUMAN_APPROVAL_REQUESTED, "2026-12-11T01:00:01Z", tool_name="deploy_fix"),
        _ev("e3", "exec-parent", ExecutionEventType.HUMAN_APPROVAL_GRANTED, "2026-12-11T01:00:02Z", tool_name="deploy_fix"),
        _ev("e4", "exec-parent", ExecutionEventType.TOOL_INVOKED, "2026-12-11T01:00:03Z", tool_name="deploy_fix"),
        _ev("e5", "exec-parent", ExecutionEventType.TOOL_FAILED, "2026-12-11T01:00:04Z", tool_name="deploy_fix", outcome="failed"),
        _ev(
            "e6",
            "exec-parent",
            ExecutionEventType.AGENT_DELEGATED,
            "2026-12-11T01:00:05Z",
            tool_output_metadata={"delegate_agent_id": "agent-beta"},
        ),
        _ev("e7", "exec-parent", ExecutionEventType.EXECUTION_FAILED, "2026-12-11T01:00:06Z", outcome="failed"),
        _ev(
            "c1",
            "exec-child",
            ExecutionEventType.EXECUTION_STARTED,
            "2026-12-11T01:00:05Z",
            agent_id="agent-beta",
            parent_execution_id="exec-parent",
        ),
        _ev(
            "c2",
            "exec-child",
            ExecutionEventType.EXECUTION_COMPLETED,
            "2026-12-11T01:00:08Z",
            agent_id="agent-beta",
            parent_execution_id="exec-parent",
        ),
    ]

    correlated = {c.execution_id: c for c in ExecutionCorrelator().correlate(events)}
    assert correlated["exec-parent"].status == "failed"
    assert correlated["exec-parent"].child_execution_ids == ["exec-child"]

    graph = ExecutionGraphBuilder().build(correlated["exec-parent"])
    assert any(e.relation == "delegated_to" for e in graph.edges)


def test_missing_trace_id_partial_telemetry_and_unrelated_isolation() -> None:
    # Two unrelated events occurring at the exact same timestamp must NOT be merged.
    events = [
        _ev("a1", "exec-a", ExecutionEventType.EXECUTION_STARTED, "2026-12-11T01:00:00Z", trace_id=None, agent_id="agent-1"),
        _ev("a2", "exec-a", ExecutionEventType.TOOL_INVOKED, "2026-12-11T01:00:01Z", trace_id=None, agent_id="agent-1", tool_name="db_query"),
        _ev("b1", "exec-b", ExecutionEventType.EXECUTION_STARTED, "2026-12-11T01:00:00Z", trace_id="trace-b", agent_id="agent-2"),
        _ev("b2", "exec-b", ExecutionEventType.EXECUTION_COMPLETED, "2026-12-11T01:00:01Z", trace_id="trace-b", agent_id="agent-2"),
    ]

    correlated = {c.execution_id: c for c in ExecutionCorrelator().correlate(events)}
    assert len(correlated) == 2
    assert correlated["exec-a"].status == "incomplete"
    assert "missing_trace_id" in correlated["exec-a"].missing_telemetry
    assert "missing_terminal_execution_event" in correlated["exec-a"].missing_telemetry
    assert "missing_tool_outcome:db_query" in correlated["exec-a"].missing_telemetry
    assert correlated["exec-b"].status == "completed"


def test_security_analysis_and_observability_apis(tmp_path: Path) -> None:
    policy = AgentPolicyProfile(
        agent_id="agent-sec",
        allowed_tools={"read_docs"},
        allowed_resources={"arn:aws:s3:::docs-bucket"},
        approval_required_tools={"delete_records"},
        allowed_delegate_agents={"agent-helper"},
    )
    events = [
        _ev("s1", "exec-sec", ExecutionEventType.EXECUTION_STARTED, "2026-12-11T01:00:00Z", agent_id="agent-sec"),
        _ev(
            "s2",
            "exec-sec",
            ExecutionEventType.TOOL_INVOKED,
            "2026-12-11T01:00:01Z",
            agent_id="agent-sec",
            tool_name="delete_records",
            target_resource="arn:aws:secretsmanager:ap-south-1:123456789012:secret:prod-key",
            action="iam:PassRole",
            policy_decision="deny",
            outcome="denied",
            source="aws_audit",
        ),
        _ev(
            "s3",
            "exec-sec",
            ExecutionEventType.RESOURCE_ACCESSED,
            "2026-12-11T01:00:02Z",
            agent_id="agent-sec",
            target_resource="arn:aws:s3:::unauthorized-bucket",
            policy_decision="deny",
            outcome="unauthorized",
            source="aws_audit",
        ),
        _ev(
            "s4",
            "exec-sec",
            ExecutionEventType.EXTERNAL_API_CALLED,
            "2026-12-11T01:00:03Z",
            agent_id="agent-sec",
            target_resource="https://external.example.com/hook",
        ),
        _ev(
            "s5",
            "exec-sec",
            ExecutionEventType.AGENT_DELEGATED,
            "2026-12-11T01:00:04Z",
            agent_id="agent-sec",
            tool_output_metadata={"delegate_agent_id": "rogue-agent"},
        ),
        _ev("s6", "exec-sec", ExecutionEventType.EXECUTION_COMPLETED, "2026-12-11T01:00:05Z", agent_id="agent-sec"),
    ]

    ex = ExecutionCorrelator().correlate(events)[0]
    findings = ExecutionSecurityAnalyzer().analyze(ex, policy)
    patterns = {f.pattern for f in findings}
    assert {
        "unexpected_tool_invocation",
        "unapproved_tool_execution",
        "out_of_scope_resource_access",
        "sensitive_resource_access",
        "repeated_failed_authorization",
        "privilege_escalation_indicator",
        "external_communication",
        "out_of_boundary_delegation",
    }.issubset(patterns)

    app = create_app(database_url=f"sqlite:///{tmp_path / 'obs.db'}")
    app.state.observability_store.set_policy(policy)
    app.state.observability_store.add_events(events)

    client = TestClient(app)
    assert client.get("/api/v1/executions").json()["total"] == 1
    assert client.get("/api/v1/executions/exec-sec").status_code == 200
    assert client.get("/api/v1/executions/exec-sec/graph").status_code == 200
    assert client.get("/api/v1/agents/agent-sec/activity").json()["total_executions"] == 1
    assert client.get("/api/v1/agents/agent-sec/security-events").json()["total"] >= 8
    assert client.get("/api/v1/executions/does-not-exist").status_code == 404
