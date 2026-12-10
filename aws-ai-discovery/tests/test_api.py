"""Unit tests for the FastAPI discovery endpoints."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.discovery.scanner import DiscoveryScanner
from backend.main import create_app
from tests.conftest import FakePaginator, FakeSessionManager


def _build_test_client(tmp_path: Path) -> TestClient:
    app = create_app()
    lambda_client = MagicMock()
    lambda_client.can_paginate.return_value = True
    lambda_client.get_paginator.return_value = FakePaginator(
        [
            {
                "Functions": [
                    {
                        "FunctionName": "rag-api",
                        "FunctionArn": "arn:aws:lambda:ap-south-1:123456789012:function:rag-api",
                        "Runtime": "python3.12",
                        "State": "Active",
                    }
                ]
            }
        ]
    )
    lambda_client.list_tags.return_value = {"Tags": {"app": "rag"}}

    sm = FakeSessionManager({("lambda", "ap-south-1"): lambda_client})
    app.state.scanner_factory = lambda _payload: DiscoveryScanner(
        session_manager=sm, reports_dir=tmp_path
    )
    return TestClient(app)


def test_api_scan_summary_resources_and_scan_by_id(tmp_path: Path) -> None:
    client = _build_test_client(tmp_path)

    scan_resp = client.post(
        "/api/v1/discovery/scan",
        json={"regions": ["ap-south-1"], "services": ["lambda"], "save_report": True},
    )
    assert scan_resp.status_code == 200
    scan_data = scan_resp.json()
    scan_id = scan_data["scan_id"]
    assert scan_data["total_resources"] == 1

    res_resp = client.get("/api/v1/discovery/resources", params={"service": "lambda"})
    assert res_resp.status_code == 200
    assert res_resp.json()["total"] == 1
    assert res_resp.json()["items"][0]["resource_name"] == "rag-api"

    summary_resp = client.get("/api/v1/discovery/summary")
    assert summary_resp.status_code == 200
    assert summary_resp.json()["scan_id"] == scan_id
    assert summary_resp.json()["counts_by_service"] == {"lambda": 1}

    by_id_resp = client.get(f"/api/v1/discovery/scans/{scan_id}")
    assert by_id_resp.status_code == 200
    assert by_id_resp.json()["scan_id"] == scan_id


def test_api_validation_and_not_found_errors(tmp_path: Path) -> None:
    client = _build_test_client(tmp_path)

    bad_req = client.post("/api/v1/discovery/scan", json={"regions": []})
    assert bad_req.status_code == 422
    assert bad_req.json()["error_code"] == "VALIDATION_ERROR"

    bad_svc = client.post(
        "/api/v1/discovery/scan",
        json={"regions": ["ap-south-1"], "services": ["unknown-service"]},
    )
    assert bad_svc.status_code == 400
    assert bad_svc.json()["error_code"] == "INVALID_REQUEST"

    missing = client.get("/api/v1/discovery/scans/nonexistent")
    assert missing.status_code == 404
    assert missing.json()["error_code"] == "SCAN_NOT_FOUND"
