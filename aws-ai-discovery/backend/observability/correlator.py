"""Correlation engine for grouping observable agent execution events."""

from __future__ import annotations

from collections import defaultdict

from backend.observability.schemas import (
    CorrelatedExecution,
    ExecutionEvent,
    ExecutionEventType,
)


class ExecutionCorrelator:
    """Correlates execution events by ID, trace, parent-child links, and entity identity."""

    def correlate(self, events: list[ExecutionEvent]) -> list[CorrelatedExecution]:
        """Group events into CorrelatedExecution records without timestamp-only merging."""
        by_exec: dict[str, list[ExecutionEvent]] = defaultdict(list)
        for ev in events:
            by_exec[ev.execution_id].append(ev)

        children_by_parent: dict[str, list[str]] = defaultdict(list)
        for exec_id, exec_events in by_exec.items():
            for ev in exec_events:
                if ev.parent_execution_id and exec_id not in children_by_parent[ev.parent_execution_id]:
                    children_by_parent[ev.parent_execution_id].append(exec_id)

        correlated: list[CorrelatedExecution] = []
        for exec_id, exec_events in by_exec.items():
            ordered = sorted(exec_events, key=lambda e: (e.timestamp, e.event_id))
            first = ordered[0]
            last = ordered[-1]

            trace_id = next((e.trace_id for e in ordered if e.trace_id), None)
            parent_id = next(
                (e.parent_execution_id for e in ordered if e.parent_execution_id), None
            )

            types_seen = {e.event_type for e in ordered}
            missing: list[str] = []

            if trace_id is None:
                missing.append("missing_trace_id")
            if ExecutionEventType.EXECUTION_STARTED not in types_seen:
                missing.append("missing_execution_started")
            if not (
                ExecutionEventType.EXECUTION_COMPLETED in types_seen
                or ExecutionEventType.EXECUTION_FAILED in types_seen
            ):
                missing.append("missing_terminal_execution_event")

            invoked_tools = {
                e.tool_name
                for e in ordered
                if e.event_type == ExecutionEventType.TOOL_INVOKED and e.tool_name
            }
            finished_tools = {
                e.tool_name
                for e in ordered
                if e.event_type
                in {ExecutionEventType.TOOL_SUCCEEDED, ExecutionEventType.TOOL_FAILED}
                and e.tool_name
            }
            for unclosed_tool in sorted(invoked_tools - finished_tools):
                missing.append(f"missing_tool_outcome:{unclosed_tool}")

            if ExecutionEventType.HUMAN_APPROVAL_REQUESTED in types_seen and not (
                ExecutionEventType.HUMAN_APPROVAL_GRANTED in types_seen
                or ExecutionEventType.HUMAN_APPROVAL_DENIED in types_seen
            ):
                missing.append("missing_human_approval_decision")

            if ExecutionEventType.EXECUTION_FAILED in types_seen:
                status = "failed"
            elif ExecutionEventType.EXECUTION_COMPLETED in types_seen:
                status = "completed"
            else:
                status = "incomplete"

            sources_seen = {e.source for e in ordered}
            coverage = {
                "has_trace_id": trace_id is not None,
                "has_lifecycle_boundaries": (
                    ExecutionEventType.EXECUTION_STARTED in types_seen
                    and (
                        ExecutionEventType.EXECUTION_COMPLETED in types_seen
                        or ExecutionEventType.EXECUTION_FAILED in types_seen
                    )
                ),
                "has_application_telemetry": "application_telemetry" in sources_seen,
                "has_audit_telemetry": "aws_audit" in sources_seen,
            }

            correlated.append(
                CorrelatedExecution(
                    execution_id=exec_id,
                    parent_execution_id=parent_id,
                    child_execution_ids=sorted(children_by_parent.get(exec_id, [])),
                    trace_id=trace_id,
                    workload_id=first.workload_id,
                    agent_id=first.agent_id,
                    status=status,
                    started_at=first.timestamp,
                    ended_at=last.timestamp,
                    event_count=len(ordered),
                    events=ordered,
                    missing_telemetry=missing,
                    telemetry_coverage=coverage,
                )
            )

        return sorted(correlated, key=lambda c: (c.started_at or "", c.execution_id))
