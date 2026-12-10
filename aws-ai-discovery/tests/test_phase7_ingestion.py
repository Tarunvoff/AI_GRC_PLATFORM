"""Tests for ExecutionIngestor, DB persistence, and /api/v1/executions/ingest."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import create_app


def test_ingest_execution_events_persists_to_store_and_db(tmp_path: Path) -> None:
    app = create_app(database_url=f"sqlite:///{tmp_path / 'ingest.db'}")
    client = TestClient(app)

    payload = [
        {
            "execution_id": "exec-ing-1",
            "workload_id": "wl-1",
            "agent_id": "ops-agent",
            "event_type": "execution_started",
            "timestamp": "2026-12-11T01:55:00Z",
            "trace_id": "trace-ing-1",
            "source": "application_telemetry",
        },
        {
            "execution_id": "exec-ing-1",
            "workload_id": "wl-1",
            "agent_id": "ops-agent",
            "event_type": "model_invoked",
            "timestamp": "2026-12-11T01:55:01Z",
            "model_provider": "bedrock",
            "model_id": "amazon.nova-pro-v1:0",
            "trace_id": "trace-ing-1",
            "source": "application_telemetry",
        },
        {
            "execution_id": "exec-ing-1",
            "workload_id": "wl-1",
            "agent_id": "ops-agent",
            "event_type": "execution_completed",
            "timestamp": "2026-12-11T01:55:02Z",
            "trace_id": "trace-ing-1",
            "source": "application_telemetry",
        },
    ]

    resp = client.post("/api/v1/executions/ingest", json=payload)
    assert resp.status_code == 200
    assert resp.json() == {"received": 3, "added": 3}

    ex_resp = client.get("/api/v1/executions/exec-ing-1")
    assert ex_resp.status_code == 200
    assert ex_resp.json()["status"] == "completed"

    db_events = app.state.repository.list_execution_events(agent_id="ops-agent")
    assert len(db_events) == 3
