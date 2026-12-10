"""Causal execution graph builder: Agent -> Model -> Tool -> Identity -> Resource -> Action -> Outcome."""

from __future__ import annotations

from backend.observability.schemas import (
    CorrelatedExecution,
    ExecutionEventType,
    ExecutionGraph,
    GraphEdge,
    GraphNode,
)


class ExecutionGraphBuilder:
    """Reconstructs a directed causal graph from correlated execution events."""

    def build(self, execution: CorrelatedExecution) -> ExecutionGraph:
        """Build an ExecutionGraph preserving evidence sources on every edge."""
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
            return node_id

        def add_edge(
            src: str,
            dst: str,
            relation: str,
            evidence_source: str,
            event_id: str,
            timestamp: str,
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
                    f"action:{ev.action}:{ev.event_id}", "Action", ev.action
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
                    f"outcome:{ev.outcome}:{ev.event_id}",
                    "Outcome",
                    ev.outcome,
                    policy_decision=ev.policy_decision,
                )
                add_edge(
                    current_anchor,
                    out_node,
                    "resulted_in",
                    ev.source,
                    ev.event_id,
                    ev.timestamp,
                )

        for gap in execution.missing_telemetry:
            gap_node = add_node(f"missing:{gap}", "MissingTelemetry", gap)
            add_edge(
                agent_node,
                gap_node,
                "missing_telemetry",
                "observability_correlator",
                f"gap:{gap}",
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
