"""Causal execution graph builder: Agent -> Model -> Tool -> Identity -> Resource -> Action -> Outcome."""

from __future__ import annotations

from typing import Any

from backend.observability.schemas import (
    CorrelatedExecution,
    ExecutionEventType,
    ExecutionGraph,
    GraphEdge,
    GraphNode,
)


_MISSING_TELEMETRY_INFO: dict[str, dict[str, str]] = {
    "missing_trace_id": {
        "title": "Missing execution correlation ID",
        "explanation": "The tool or model activity was observed, but the event did not contain a trace_id to link it across distributed services.",
        "impact": "The platform can observe the activity but cannot establish full end-to-end trace correlation.",
        "missing_field": "trace_id",
    },
    "missing_execution_started": {
        "title": "Missing execution start event",
        "explanation": "Events were observed for this execution_id, but no initial execution_started record was captured.",
        "impact": "Initial user trigger, principal, or entry context may be incomplete.",
        "missing_field": "execution_started",
    },
    "missing_terminal_execution_event": {
        "title": "Missing terminal execution outcome",
        "explanation": "The execution began or invoked tools, but no execution_completed or execution_failed event was recorded.",
        "impact": "Final completion status is inferred as incomplete rather than confirmed.",
        "missing_field": "execution_completed / execution_failed",
    },
    "missing_human_approval_decision": {
        "title": "Pending or missing human approval decision",
        "explanation": "A human_approval_requested event was observed without a subsequent human_approval_granted or human_approval_denied event.",
        "impact": "Approval outcome cannot be confirmed from available telemetry.",
        "missing_field": "human_approval_granted / human_approval_denied",
    },
}


def describe_missing_telemetry(gap: str) -> dict[str, str]:
    """Return a human-readable explanation for a missing telemetry indicator."""
    if gap in _MISSING_TELEMETRY_INFO:
        return {"code": gap, **_MISSING_TELEMETRY_INFO[gap]}
    if gap.startswith("missing_tool_outcome:"):
        tool = gap.split(":", 1)[1]
        return {
            "code": gap,
            "title": f"Missing outcome for tool '{tool}'",
            "explanation": f"Tool '{tool}' was invoked, but no matching tool_succeeded or tool_failed event was recorded.",
            "impact": "The platform cannot confirm whether the tool operation succeeded or failed.",
            "missing_field": "tool_succeeded / tool_failed",
        }
    return {
        "code": gap,
        "title": gap.replace("_", " ").capitalize(),
        "explanation": "Required telemetry field or lifecycle event was not present in the ingested logs.",
        "impact": "Execution completeness is partial.",
        "missing_field": gap,
    }


class ExecutionGraphBuilder:
    """Reconstructs a directed causal graph from correlated execution events."""

    def build(self, execution: CorrelatedExecution) -> ExecutionGraph:
        """Build an ExecutionGraph preserving evidence sources and grouping repeated invocations."""
        nodes: dict[str, GraphNode] = {}
        edges: list[GraphEdge] = []
        edge_keys: set[tuple[str, str, str]] = set()

        def add_node(node_id: str, node_type: str, label: str, **meta: object) -> str:
            if node_id not in nodes:
                nodes[node_id] = GraphNode(
                    node_id=node_id,
                    node_type=node_type,
                    label=label,
                    metadata=dict(meta),
                )
            else:
                for k, v in meta.items():
                    if k not in nodes[node_id].metadata:
                        nodes[node_id].metadata[k] = v
            return node_id

        def record_occurrence(node_id: str, event_id: str, timestamp: str, detail: dict[str, Any] | None = None) -> None:
            m = nodes[node_id].metadata
            m["count"] = int(m.get("count", 0)) + 1
            ev_ids = m.setdefault("event_ids", [])
            if event_id not in ev_ids:
                ev_ids.append(event_id)
            if detail is not None:
                occ = m.setdefault("occurrences", [])
                occ.append({"event_id": event_id, "timestamp": timestamp, **detail})

        def add_edge(
            src: str,
            dst: str,
            relation: str,
            evidence_source: str,
            event_id: str,
            timestamp: str,
            semantic: str = "observed",
        ) -> None:
            key = (src, dst, relation)
            if key not in edge_keys:
                edge_keys.add(key)
                edges.append(
                    GraphEdge(
                        source_id=src,
                        target_id=dst,
                        relation=relation,
                        source=evidence_source,
                        evidence_ids=[event_id],
                        timestamp=timestamp,
                    )
                )
            else:
                for e in edges:
                    if (e.source_id, e.target_id, e.relation) == key and event_id not in e.evidence_ids:
                        e.evidence_ids.append(event_id)

        agent_node = add_node(
            f"agent:{execution.agent_id}",
            "Agent",
            execution.agent_id,
            workload_id=execution.workload_id,
        )

        last_model_node: str | None = None
        last_tool_node: str | None = None

        for ev in execution.events:
            current_anchor = agent_node

            if ev.model_id:
                model_node = add_node(
                    f"model:{ev.model_id}",
                    "Model",
                    ev.model_id,
                    provider=ev.model_provider,
                )
                add_edge(
                    agent_node,
                    model_node,
                    "invoked_model",
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )
                last_model_node = model_node
                current_anchor = model_node

            if ev.tool_name:
                tool_node = add_node(f"tool:{ev.tool_name}", "Tool", ev.tool_name)
                record_occurrence(
                    tool_node,
                    ev.event_id,
                    ev.timestamp,
                    {"event_type": ev.event_type.value, "policy_decision": ev.policy_decision, "outcome": ev.outcome},
                )
                parent_for_tool = last_tool_node if (
                    ev.event_type == ExecutionEventType.TOOL_INVOKED
                    and last_tool_node is not None
                    and last_tool_node != tool_node
                ) else (last_model_node or agent_node)

                rel = ev.event_type.value
                add_edge(
                    parent_for_tool,
                    tool_node,
                    rel,
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )
                last_tool_node = tool_node
                current_anchor = tool_node

            if ev.identity:
                id_node = add_node(f"identity:{ev.identity}", "Identity", ev.identity)
                add_edge(
                    current_anchor,
                    id_node,
                    "acted_as",
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )
                current_anchor = id_node

            if ev.target_resource:
                res_node = add_node(
                    f"resource:{ev.target_resource}", "Resource", ev.target_resource
                )
                record_occurrence(res_node, ev.event_id, ev.timestamp, {"action": ev.action, "outcome": ev.outcome})
                add_edge(
                    current_anchor,
                    res_node,
                    "targeted_resource",
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )
                current_anchor = res_node

            if ev.action:
                act_node = add_node(
                    f"action:{current_anchor}:{ev.action}", "Action", ev.action
                )
                record_occurrence(
                    act_node,
                    ev.event_id,
                    ev.timestamp,
                    {"event_type": ev.event_type.value, "tool": ev.tool_name, "policy_decision": ev.policy_decision, "outcome": ev.outcome},
                )
                add_edge(
                    current_anchor,
                    act_node,
                    ev.event_type.value,
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )
                current_anchor = act_node

            if ev.event_type == ExecutionEventType.AGENT_DELEGATED and ev.tool_output_metadata.get(
                "delegate_agent_id"
            ):
                delegate_id = str(ev.tool_output_metadata["delegate_agent_id"])
                del_node = add_node(f"agent:{delegate_id}", "Agent", delegate_id)
                add_edge(
                    agent_node,
                    del_node,
                    "delegated_to",
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )

            if ev.outcome and ev.outcome != "unknown":
                out_node = add_node(
                    f"outcome:{current_anchor}:{ev.outcome}:{ev.policy_decision or ''}",
                    "Outcome",
                    ev.outcome,
                    policy_decision=ev.policy_decision,
                )
                record_occurrence(
                    out_node,
                    ev.event_id,
                    ev.timestamp,
                    {"policy_decision": ev.policy_decision, "tool": ev.tool_name},
                )
                add_edge(
                    current_anchor,
                    out_node,
                    "resulted_in",
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )

        if execution.missing_telemetry:
            gap_details = [describe_missing_telemetry(gap) for gap in execution.missing_telemetry]
            summary_label = (
                gap_details[0]["title"]
                if len(gap_details) == 1
                else f"{len(gap_details)} Telemetry Gaps Detected"
            )
            gap_node = add_node(
                "missing:telemetry_gaps",
                "MissingTelemetry",
                summary_label,
                gaps=gap_details,
                count=len(gap_details),
            )
            add_edge(
                agent_node,
                gap_node,
                "missing_telemetry",
                "observability_correlator",
                f"gap:{','.join(execution.missing_telemetry)}",
                execution.ended_at or "",
            )

        return ExecutionGraph(
            execution_id=execution.execution_id,
            trace_id=execution.trace_id,
            parent_execution_id=execution.parent_execution_id,
            child_execution_ids=execution.child_execution_ids,
            nodes=list(nodes.values()),
            edges=edges,
            missing_telemetry=execution.missing_telemetry,
        )
