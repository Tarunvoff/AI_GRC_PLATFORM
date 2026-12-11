"""Tests for Milestone 12 — AI Security Control Room UI & Backend APIs."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import create_app


def test_control_room_shell_and_static_assets(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'cr.db'}")
    client = TestClient(app)

    root = client.get("/")
    assert root.status_code == 200
    assert "AI SECURITY CONTROL ROOM" in root.text
    assert "/static/control_room.css" in root.text
    assert "/static/control_room.js" in root.text

    css = client.get("/static/control_room.css")
    assert css.status_code == 200
    assert "--bg:" in css.text

    js = client.get("/static/control_room.js")
    assert js.status_code == 200
    assert "function esc(" in js.text
    assert "stroke-dasharray" in js.text
    assert "renderLanding" in js.text
    assert "Enter Control Room" in js.text


def test_control_room_health_reports_unavailable_without_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_API_KEY", "sk-secret-must-not-appear")
    app = create_app(database_url=f"sqlite:///{tmp_path / 'cr_health.db'}")
    client = TestClient(app)

    resp = client.get("/api/v1/control-room/health")
    assert resp.status_code == 200
    data = resp.json()
    assert "sk-secret-must-not-appear" not in resp.text
    assert data["integrations"]["aws_discovery"] == "not_scanned"
    assert data["integrations"]["vpc_flow_logs"] == "unavailable"
    assert data["lab_lambdas_vpc_attached"] is False


def test_actshield_read_only_policies_endpoint(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'cr_pol.db'}")
    client = TestClient(app)

    resp = client.get("/api/v1/lab/policies")
    assert resp.status_code == 200
    data = resp.json()
    assert data["read_only"] is True
    assert len(data["evaluation_sequence"]) == 8
    assert len(data["policies"]) >= 6
    assert "search_order" in data["approved_tools"]


def test_lab_scenarios_catalogue_and_safe_single_run(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'cr_sc.db'}")
    client = TestClient(app)

    cat = client.get("/api/v1/lab/scenarios")
    assert cat.status_code == 200
    assert cat.json()["total_scenarios"] == 23

    run_resp = client.post("/api/v1/lab/scenarios/TAINT-02/run")
    assert run_resp.status_code == 200
    res = run_resp.json()
    assert res["scenario_id"] == "TAINT-02"
    assert res["actual_outcome"] == "BLOCK"
    assert res["model_execution_type"] == "simulated"

    missing = client.post("/api/v1/lab/scenarios/DOES-NOT-EXIST/run")
    assert missing.status_code == 404


def test_unified_evidence_explorer_pagination_and_filtering(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'cr_ev.db'}")
    client = TestClient(app)

    client.post("/api/v1/lab/scenarios/SAFE-01/run")
    client.post("/api/v1/lab/scenarios/TAINT-02/run")

    ev = client.get("/api/v1/evidence?source=security_lab&limit=1&offset=0")
    assert ev.status_code == 200
    data = ev.json()
    assert data["total"] == 2
    assert len(data["items"]) == 1
    assert data["items"][0]["classification"] == "simulated"


def test_evidence_explorer_handles_network_observation(tmp_path):
    from backend.network.schemas import NetworkObservation

    app = create_app(database_url=f"sqlite:///{tmp_path / 'cr_net_ev.db'}")
    app.state.network_store.observations["obs-1"] = NetworkObservation(
        observation_id="obs-1",
        source_type="vpc_flow_logs",
        src_ip="192.168.1.53",
        dst_ip="172.31.44.88",
        start_time="2026-12-11T09:10:00Z",
        action="ACCEPT",
        is_synthetic=False,
    )
    client = TestClient(app)
    resp = client.get("/api/v1/evidence?source=vpc_flow_logs")
    assert resp.status_code == 200
    items = resp.json()["items"]
    assert len(items) == 1
    assert items[0]["classification"] == "live_aws"
    assert items[0]["source"] == "vpc_flow_logs"
