"""FastAPI routes for AI Agent Execution Observability, Causal Graphs, and Security."""

from __future__ import annotations

from collections import Counter
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.observability.correlator import ExecutionCorrelator
from backend.observability.graph_builder import ExecutionGraphBuilder
from backend.observability.ingestor import ExecutionIngestor
from backend.observability.schemas import CorrelatedExecution, ExecutionGraph
from backend.observability.security_analyzer import ExecutionSecurityAnalyzer
from backend.observability.store import ExecutionObservabilityStore

router = APIRouter(prefix="/api/v1", tags=["Observability"])


def _get_obs_store(request: Request) -> ExecutionObservabilityStore:
    return request.app.state.observability_store


@router.post("/executions/ingest")
def ingest_execution_events(
    records: list[dict[str, Any]],
    request: Request,
) -> dict[str, Any]:
    """Ingest structured execution telemetry records into the observability store and DB."""
    try:
        events = ExecutionIngestor().from_raw_log_records(records)
    except Exception as exc:
        raise HTTPException(
            status_code=422,
            detail={"error_code": "INVALID_EXECUTION_EVENT", "message": str(exc)},
        ) from exc

    store = _get_obs_store(request)
    added = store.add_events(events)
    repo = getattr(request.app.state, "repository", None)
    if repo is not None and events:
        repo.save_execution_events(events)

    return {
        "received": len(events),
        "added": added,
    }


@router.get("/executions")
def list_executions(
    request: Request,
    agent_id: str | None = Query(default=None, description="Filter by agent ID."),
    workload_id: str | None = Query(default=None, description="Filter by workload ID."),
    status: str | None = Query(default=None, description="Filter by status (completed, failed, incomplete)."),
) -> dict[str, Any]:
    """List correlated agent executions with telemetry coverage and missing indicators."""
    store = _get_obs_store(request)
    events = store.list_events(agent_id=agent_id, workload_id=workload_id)
    executions = ExecutionCorrelator().correlate(events)
    if status:
        st = status.strip().lower()
        executions = [e for e in executions if e.status == st]
    return {
        "total": len(executions),
        "items": [e.model_dump(mode="json") for e in executions],
    }


@router.get("/executions/{execution_id}", response_model=CorrelatedExecution)
def get_execution(execution_id: str, request: Request) -> CorrelatedExecution:
    """Return correlated events and telemetry coverage for a single execution."""
    store = _get_obs_store(request)
    events = store.list_events(execution_id=execution_id)
    if not events:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "EXECUTION_NOT_FOUND",
                "message": f"Execution '{execution_id}' was not found.",
            },
        )
    return ExecutionCorrelator().correlate(events)[0]


@router.get("/executions/combined/graph")
def get_combined_execution_graph(request: Request) -> dict[str, Any]:
    """Return a unified causal map: Workload (Agent / Non-Agent) -> Model -> Tool -> Resource -> Outcome."""
    store = _get_obs_store(request)
    events = store.list_events()
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}

    def add_node(nid: str, ntype: str, label: str, **meta: Any) -> str:
        if nid not in nodes:
            nodes[nid] = {"node_id": nid, "node_type": ntype, "label": label, "metadata": {"count": 1, **meta}}
        else:
            nodes[nid]["metadata"]["count"] = int(nodes[nid]["metadata"].get("count", 0)) + 1
        return nid

    def add_edge(src: str, dst: str, rel: str, source: str, ev_id: str, ts: str, decision: str | None = None) -> None:
        key = (src, dst, rel)
        if key not in edges:
            edges[key] = {
                "source_id": src,
                "target_id": dst,
                "relation": rel,
                "source": source,
                "evidence_ids": [ev_id],
                "timestamp": ts,
                "policy_decision": decision,
            }
        elif ev_id not in edges[key]["evidence_ids"]:
            edges[key]["evidence_ids"].append(ev_id)

    for ev in events:
        wl_name = ev.agent_id or ev.workload_id or "unknown_workload"
        is_non_agent = "chatbot" in wl_name.lower() or "non_agent" in str(ev.action or "").lower()
        wl_node = add_node(
            f"workload:{wl_name}",
            "Agent",
            wl_name,
            workload_kind="Non-Agent Chatbot" if is_non_agent else "AI Agent",
        )
        anchor = wl_node
        if ev.model_id:
            m_node = add_node(f"model:{ev.model_id}", "Model", ev.model_id, provider=ev.model_provider)
            add_edge(anchor, m_node, "invoked_model", ev.source, ev.event_id, ev.timestamp)
            anchor = m_node
        if ev.tool_name and ev.tool_name != "unspecified_tool":
            t_node = add_node(f"tool:{ev.tool_name}", "Tool", ev.tool_name, policy_decision=ev.policy_decision)
            add_edge(anchor, t_node, ev.event_type.value, ev.source, ev.event_id, ev.timestamp, ev.policy_decision)
            anchor = t_node
        if ev.target_resource:
            r_node = add_node(f"resource:{ev.target_resource}", "Resource", ev.target_resource)
            add_edge(anchor, r_node, "targeted_resource", ev.source, ev.event_id, ev.timestamp, ev.policy_decision)
            anchor = r_node
        if ev.outcome and ev.outcome not in ("unknown", "started"):
            o_node = add_node(
                f"outcome:{ev.outcome}:{ev.policy_decision or ''}",
                "Outcome",
                ev.outcome,
                policy_decision=ev.policy_decision,
            )
            add_edge(anchor, o_node, "resulted_in", ev.source, ev.event_id, ev.timestamp, ev.policy_decision)

    return {
        "execution_id": "combined",
        "trace_id": "all-workloads",
        "nodes": list(nodes.values()),
        "edges": list(edges.values()),
        "missing_telemetry": [],
    }


@router.get("/executions/{execution_id}/graph", response_model=ExecutionGraph)
def get_execution_graph(execution_id: str, request: Request) -> ExecutionGraph:
    """Return the directed causal graph for a single execution."""
    store = _get_obs_store(request)
    all_events = store.list_events()
    correlated = ExecutionCorrelator().correlate(all_events)
    target = next((c for c in correlated if c.execution_id == execution_id), None)
    if target is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "EXECUTION_NOT_FOUND",
                "message": f"Execution '{execution_id}' was not found.",
            },
        )
    return ExecutionGraphBuilder().build(target)


@router.get("/agents/{agent_id}/activity")
def get_agent_activity(agent_id: str, request: Request) -> dict[str, Any]:
    """Return execution, model, tool, resource, approval, and failure statistics for an agent."""
    store = _get_obs_store(request)
    events = store.list_events(agent_id=agent_id)
    if not events:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "AGENT_ACTIVITY_NOT_FOUND",
                "message": f"No execution activity recorded for agent '{agent_id}'.",
            },
        )
    executions = ExecutionCorrelator().correlate(events)
    model_counts = dict(Counter(e.model_id for e in events if e.model_id))
    tool_counts = dict(Counter(e.tool_name for e in events if e.tool_name))
    resource_counts = dict(Counter(e.target_resource for e in events if e.target_resource))
    failed_events = [
        e.model_dump(mode="json")
        for e in events
        if e.event_type.value in {"tool_failed", "execution_failed", "human_approval_denied"}
    ]
    approval_events = [
        e.model_dump(mode="json")
        for e in events
        if e.event_type.value.startswith("human_approval_")
    ]

    return {
        "agent_id": agent_id,
        "total_executions": len(executions),
        "total_events": len(events),
        "model_invocations": model_counts,
        "tool_usage": tool_counts,
        "resource_access": resource_counts,
        "failed_actions_count": len(failed_events),
        "failed_actions": failed_events,
        "approval_events_count": len(approval_events),
        "approval_events": approval_events,
        "executions": [ex.model_dump(mode="json") for ex in executions],
    }


@router.get("/agents/{agent_id}/security-events")
def get_agent_security_events(agent_id: str, request: Request) -> dict[str, Any]:
    """Analyze and return observable security findings for an agent's executions."""
    store = _get_obs_store(request)
    events = store.list_events(agent_id=agent_id)
    if not events:
        raise HTTPException(
            status_code=404,
            detail={
                "error_code": "AGENT_ACTIVITY_NOT_FOUND",
                "message": f"No execution activity recorded for agent '{agent_id}'.",
            },
        )
    executions = ExecutionCorrelator().correlate(events)
    policy = store.get_policy(agent_id)
    analyzer = ExecutionSecurityAnalyzer()

    findings = []
    for ex in executions:
        findings.extend(analyzer.analyze(ex, policy))

    return {
        "agent_id": agent_id,
        "total": len(findings),
        "items": [f.model_dump(mode="json") for f in findings],
    }
