"""Tests for Dashboard Explainability & Contextual Intelligence Upgrade."""

from __future__ import annotations

from fastapi.testclient import TestClient

from backend.main import create_app


def test_explain_kpi_and_not_found(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'exp.db'}")
    client = TestClient(app)

    kpi = client.get("/api/v1/explain/kpi/resources?value=178")
    assert kpi.status_code == 200
    data = kpi.json()
    assert data["object_type"] == "kpi"
    assert data["title"] == "Total Discovered AWS Resources"
    assert len(data["recommended_investigation"]) >= 1

    missing = client.get("/api/v1/explain/workload/does-not-exist")
    assert missing.status_code == 404


def test_network_topology_and_explainability_sidebar_ui(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'topo.db'}")
    client = TestClient(app)

    topo = client.get("/api/v1/network/topology")
    assert topo.status_code == 200
    tdata = topo.json()
    assert "vpcs" in tdata
    assert "subnets" in tdata
    assert "security_groups" in tdata
    assert "lambdas_in_vpc" in tdata

    root = client.get("/")
    assert root.status_code == 200
    assert "explainSidebar" in root.text

    js = client.get("/static/control_room.js").text
    assert "openExplain" in js
    assert "closeExplain" in js
    assert "Environment Architecture Infographic" in js
    assert "graph_edge" in js
    assert "renderAgents" in js
    assert "renderTools" in js
    assert "renderRelationships" in js
    assert "openPageExplain" in js
    assert "explainToggleBtn" in root.text
    assert "explainResizer" in root.text


def test_agent_tool_relationship_intelligence_and_grouped_graph(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'intel.db'}")
    client = TestClient(app)

    # Ingest 3 repeated tool invocations + 1 block without trace_id
    events = [
        {
            "event_id": f"e-{i}",
            "execution_id": "exec-grp-1",
            "workload_id": "ai-sec-lab-agent",
            "agent_id": "ai-sec-lab-agent",
            "event_type": "tool_invoked",
            "timestamp": f"2026-12-11T10:00:0{i}Z",
            "model_provider": "ollama",
            "model_id": "qwen2.5:7b",
            "tool_name": "search_order",
            "target_resource": "arn:aws:dynamodb:ap-south-1:028231499426:table/ai-sec-lab-orders",
            "action": "dynamodb:GetItem",
            "policy_decision": "ALLOW",
            "outcome": "succeeded",
            "source": "live_lambda",
        }
        for i in range(1, 4)
    ]
    events.append(
        {
            "event_id": "e-4",
            "execution_id": "exec-grp-1",
            "workload_id": "ai-sec-lab-agent",
            "agent_id": "ai-sec-lab-agent",
            "event_type": "tool_selected",
            "timestamp": "2026-12-11T10:00:05Z",
            "model_provider": "ollama",
            "model_id": "qwen2.5:7b",
            "tool_name": "simulate_refund",
            "policy_decision": "BLOCK",
            "outcome": "blocked",
            "source": "live_lambda",
        }
    )

    ing = client.post("/api/v1/executions/ingest", json=events)
    assert ing.status_code == 200

    agents_resp = client.get("/api/v1/intelligence/agents")
    assert agents_resp.status_code == 200
    adata = agents_resp.json()
    assert adata["summary"]["total_agents"] >= 1
    lab_agent = next(a for a in adata["agents"] if a["agent_id"] == "ai-sec-lab-agent")
    assert "search_order" in lab_agent["tools"]["invoked"]
    assert "simulate_refund" in lab_agent["tools"]["selected"]
    assert "simulate_refund" in lab_agent["tools"]["blocked"]
    assert "simulate_refund" not in lab_agent["tools"]["invoked"]

    tools_resp = client.get("/api/v1/intelligence/tools")
    assert tools_resp.status_code == 200
    tdata = tools_resp.json()
    assert tdata["summary"]["registered_tools"] >= 7
    so = next(t for t in tdata["tools"] if t["tool_name"] == "search_order")
    assert so["counts"]["invoked"] == 3

    rel_resp = client.get("/api/v1/intelligence/relationships?agent_id=ai-sec-lab-agent")
    assert rel_resp.status_code == 200
    assert rel_resp.json()["total"] >= 1

    graph_resp = client.get("/api/v1/executions/exec-grp-1/graph")
    assert graph_resp.status_code == 200
    g = graph_resp.json()
    action_nodes = [n for n in g["nodes"] if n["node_type"] == "Action"]
    assert len(action_nodes) == 1
    assert action_nodes[0]["metadata"]["count"] == 3
    gap_nodes = [n for n in g["nodes"] if n["node_type"] == "MissingTelemetry"]
    assert len(gap_nodes) == 1
    assert len(gap_nodes[0]["metadata"]["gaps"]) >= 1

    seed_resp = client.post("/api/v1/executions/seed-known-agents")
    assert seed_resp.status_code == 200
    sdata = seed_resp.json()
    assert "ai-sec-lab-ops-agent" in sdata["seeded_agents"]
    assert "ai-sec-lab-rag-agent" in sdata["seeded_agents"]
    assert "ai-sec-lab-chatbot" in sdata["seeded_agents"]
    assert sdata["events_added"] >= 10
    ops_graph = client.get("/api/v1/executions/exec-lab-ops-001/graph")
    assert ops_graph.status_code == 200
    rag_graph = client.get("/api/v1/executions/exec-lab-rag-002/graph")
    assert rag_graph.status_code == 200
    combined = client.get("/api/v1/executions/combined/graph")
    assert combined.status_code == 200
    c_nodes = {n["label"] for n in combined.json()["nodes"]}
    assert "ai-sec-lab-chatbot" in c_nodes
    assert "ai-sec-lab-ops-agent" in c_nodes
