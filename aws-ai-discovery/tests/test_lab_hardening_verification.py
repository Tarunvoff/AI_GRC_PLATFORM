"""Verification tests for report loading, provenance separation, filters, and restart."""

from __future__ import annotations

import json
import time
from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.main import create_app
from backend.network.cloudwatch_collector import CloudWatchNetworkCollector
from tests.conftest import FakeSessionManager


def test_report_loading_idempotent_protected_and_validated(tmp_path: Path) -> None:
    app = create_app(database_url=f"sqlite:///{tmp_path / 'lab_load.db'}")
    client = TestClient(app)

    # 1. Path traversal outside reports/ must be rejected (400)
    trav = client.post("/api/v1/lab/scenarios/load", params={"report_path": "../backend/main.py"})
    assert trav.status_code == 400
    assert trav.json()["error_code"] == "INVALID_REPORT_PATH"

    # 2. Invalid JSON / unexpected schema must be rejected (422)
    bad_file = Path("reports/_test_invalid_lab_report.json")
    bad_file.parent.mkdir(parents=True, exist_ok=True)
    bad_file.write_text(json.dumps({"unexpected": "schema"}), encoding="utf-8")
    try:
        bad_resp = client.post(
            "/api/v1/lab/scenarios/load",
            params={"report_path": str(bad_file)},
        )
        assert bad_resp.status_code == 422
        assert bad_resp.json()["error_code"] == "INVALID_REPORT_SCHEMA"
    finally:
        bad_file.unlink(missing_ok=True)

    # 3. Loading actual report twice does NOT duplicate scenario results
    if Path("reports/lab_scenarios_report.json").exists():
        r1 = client.post("/api/v1/lab/scenarios/load")
        assert r1.status_code == 200
        count1 = r1.json()["loaded"]
        r2 = client.post("/api/v1/lab/scenarios/load")
        assert r2.status_code == 200
        assert r2.json()["loaded"] == count1

        summary = client.get("/api/v1/lab/monitoring/summary").json()
        assert summary["total_scenarios_executed"] == count1
        assert summary["simulated_model_decisions"] == count1
        assert summary["real_model_executions"] == 0

        # 4. OWASP and policy-decision filters against actual data
        asi03 = client.get("/api/v1/lab/monitoring/summary", params={"owasp": "ASI03"}).json()
        assert asi03["total_scenarios_executed"] >= 1
        assert all("ASI03" in r["owasp_mapping"] for r in asi03["results"])

        blocked = client.get("/api/v1/lab/monitoring/summary", params={"decision": "BLOCK"}).json()
        assert blocked["total_scenarios_executed"] >= 1
        assert all(r["actual_outcome"] == "BLOCK" for r in blocked["results"])


def test_app_restart_recovers_persistent_checkpoint(tmp_path: Path) -> None:
    db_url = f"sqlite:///{tmp_path / 'restart_app.db'}"
    ev_ts = int(time.time() * 1000) - 30_000

    ec2_client = MagicMock()
    ec2_client.describe_flow_logs.return_value = {
        "FlowLogs": [
            {
                "LogDestinationType": "cloud-watch-logs",
                "LogGroupName": "/aws/vpc/flowlogs",
                "DeliverLogsStatus": "SUCCESS",
            }
        ]
    }
    r53_client = MagicMock()
    r53_client.list_resolver_query_log_configs.return_value = {"ResolverQueryLogConfigs": []}
    logs_client = MagicMock()
    logs_client.filter_log_events.side_effect = [
        {
            "events": [
                {
                    "timestamp": ev_ts,
                    "message": "2 028231499426 eni-1 172.31.1.10 1.1.1.1 50000 443 6 1 100 1796976100 1796976110 ACCEPT OK",
                }
            ]
        },
        {"events": []},
    ]
    sm = FakeSessionManager(
        {
            ("ec2", "ap-south-1"): ec2_client,
            ("route53resolver", "ap-south-1"): r53_client,
            ("logs", "ap-south-1"): logs_client,
        },
        account_id="028231499426",
    )

    # App boot 1
    app1 = create_app(database_url=db_url)
    obs1, _ = CloudWatchNetworkCollector(
        repository=app1.state.repository, account_id="028231499426"
    ).collect(sm, regions=["ap-south-1"])
    assert len(obs1) == 1

    # App restart (new FastAPI instance + new repository + new collector)
    app2 = create_app(database_url=db_url)
    obs2, _ = CloudWatchNetworkCollector(
        repository=app2.state.repository, account_id="028231499426"
    ).collect(sm, regions=["ap-south-1"])
    assert obs2 == []
    assert logs_client.filter_log_events.call_args_list[1].kwargs["startTime"] == ev_ts + 1
