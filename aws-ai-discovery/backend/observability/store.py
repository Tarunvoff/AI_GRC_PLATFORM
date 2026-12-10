"""Thread-safe store for normalized execution events and security policies."""

from __future__ import annotations

import threading

from backend.observability.schemas import AgentPolicyProfile, ExecutionEvent


class ExecutionObservabilityStore:
    """Stores execution events and optional per-agent policy boundaries."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._events_by_id: dict[str, ExecutionEvent] = {}
        self._policies: dict[str, AgentPolicyProfile] = {}

    def clear(self) -> None:
        with self._lock:
            self._events_by_id.clear()
            self._policies.clear()

    def add_events(self, events: list[ExecutionEvent]) -> int:
        """Idempotently store execution events by event_id. Returns count added."""
        added = 0
        with self._lock:
            for ev in events:
                if ev.event_id not in self._events_by_id:
                    added += 1
                self._events_by_id[ev.event_id] = ev
        return added

    def list_events(
        self,
        *,
        execution_id: str | None = None,
        agent_id: str | None = None,
        workload_id: str | None = None,
    ) -> list[ExecutionEvent]:
        with self._lock:
            items = list(self._events_by_id.values())
        if execution_id:
            items = [e for e in items if e.execution_id == execution_id]
        if agent_id:
            items = [e for e in items if e.agent_id == agent_id]
        if workload_id:
            items = [e for e in items if e.workload_id == workload_id]
        return sorted(items, key=lambda e: (e.timestamp, e.event_id))

    def set_policy(self, profile: AgentPolicyProfile) -> None:
        with self._lock:
            self._policies[profile.agent_id] = profile

    def get_policy(self, agent_id: str) -> AgentPolicyProfile | None:
        with self._lock:
            return self._policies.get(agent_id)
