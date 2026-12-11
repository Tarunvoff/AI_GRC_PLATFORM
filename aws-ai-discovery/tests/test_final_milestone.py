"""Tests for Final Milestone — Threat Frameworks (L0-L4) & Reusable ai-sec-connector SDK/CLI.

All AWS boto3 calls in this test module are mocked.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock

from botocore.exceptions import ClientError
from fastapi.testclient import TestClient

from ai_sec_connector import AISecurityConnector, ConnectorError
from ai_sec_connector.cli import main as cli_main
from backend.main import create_app


def _fake_session(*, account_id: str = "028231499426", throttle_once: bool = False, deny_s3: bool = False):
    sess = MagicMock()
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": account_id, "Arn": f"arn:aws:iam::{account_id}:user/dev"}

    lam = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = [
        {"Functions": [{"FunctionName": "my-agent-fn", "FunctionArn": f"arn:aws:lambda:ap-south-1:{account_id}:function:my-agent-fn", "Runtime": "python3.12", "Environment": {"Variables": {"OPENAI_API_KEY": "MUST_NOT_APPEAR"}}}]}
    ]
    lam.get_paginator.return_value = paginator

    s3 = MagicMock()
    if deny_s3:
        s3.list_buckets.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied"}}, "ListBuckets")
    elif throttle_once:
        s3.list_buckets.side_effect = [
            ClientError({"Error": {"Code": "Throttling", "Message": "Rate exceeded"}}, "ListBuckets"),
            {"Buckets": [{"Name": "my-safe-bucket"}]},
        ]
    else:
        s3.list_buckets.return_value = {"Buckets": [{"Name": "my-safe-bucket"}]}

    empty_pag = MagicMock()
    empty_pag.paginate.return_value = []
    ec2 = MagicMock()
    ec2.get_paginator.return_value = empty_pag
    logs = MagicMock()
    logs.get_paginator.return_value = empty_pag
    ct = MagicMock()
    ct.describe_trails.return_value = {"trailList": []}
    br = MagicMock()
    br.list_foundation_models.return_value = {"modelSummaries": []}
    sm = MagicMock()
    sm.list_endpoints.return_value = {"Endpoints": []}
    ecs = MagicMock()
    ecs.list_clusters.return_value = {"clusterArns": []}
    eks = MagicMock()
    eks.list_clusters.return_value = {"clusters": []}

    mapping = {
        "sts": sts,
        "lambda": lam,
        "s3": s3,
        "ec2": ec2,
        "logs": logs,
        "cloudtrail": ct,
        "bedrock": br,
        "sagemaker": sm,
        "ecs": ecs,
        "eks": eks,
    }
    sess.client.side_effect = lambda svc, **_kw: mapping[svc]
    return sess


def test_1_to_5_sdk_auth_assume_role_validation_retry_and_partial_failures(tmp_path):
    # Requires ExternalId >= 8 chars for STS AssumeRole
    bad = AISecurityConnector(role_arn="arn:aws:iam::111122223333:role/r", external_id="short", state_dir=tmp_path)
    try:
        bad.connect(register_with_control_room=False)
        assert False, "Expected ConnectorError for short ExternalId"
    except ConnectorError:
        pass

    # Mocked session: retry throttling + secret env value redaction
    conn = AISecurityConnector(
        aws_profile="mock-profile",
        region="ap-south-1",
        state_dir=tmp_path,
        boto_session=_fake_session(throttle_once=True),
    )
    info = conn.connect(register_with_control_room=False)
    assert info["account_id"] == "028231499426"
    disc = conn.discover()
    assert disc["total_resources"] == 2
    assert "MUST_NOT_APPEAR" not in json.dumps(disc)

    # Partial S3 AccessDenied does not abort Lambda discovery
    conn_partial = AISecurityConnector(
        region="ap-south-1",
        state_dir=tmp_path,
        boto_session=_fake_session(deny_s3=True),
    )
    disc_p = conn_partial.discover()
    assert disc_p["total_resources"] == 1
    assert any("s3:" in e for e in disc_p["errors"])


def test_6_to_9_connector_registration_revocation_tenant_isolation_and_ingestion(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'fm.db'}")
    client = TestClient(app)

    # CloudFormation template endpoint
    cfn = client.get("/api/v1/connectors/cloudformation-template")
    assert cfn.status_code == 200
    assert "AISecurityControlRoomReadOnlyRole" in cfn.text

    reg = client.post(
        "/api/v1/connectors/register",
        json={"name": "acct-a", "tenant_id": "tenant-a", "account_id": "028231499426", "regions": ["ap-south-1"]},
    )
    assert reg.status_code == 200
    reg_data = reg.json()
    token = reg_data["token"]
    cid = reg_data["connector_id"]

    # Unauthenticated ingestion rejected
    unauth = client.post("/api/v1/connectors/ingest/discovery", json={"resources": []})
    assert unauth.status_code == 401

    # Account mismatch rejected (tenant/account isolation)
    mismatch = client.post(
        "/api/v1/connectors/ingest/discovery",
        headers={"Authorization": f"Bearer {token}"},
        json={"account_id": "999999999999", "resources": []},
    )
    assert mismatch.status_code == 403

    # Valid authenticated discovery ingestion
    ok = client.post(
        "/api/v1/connectors/ingest/discovery",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "account_id": "028231499426",
            "region": "ap-south-1",
            "resources": [
                {"resource_id": "fn-1", "resource_name": "fn-1", "service": "lambda", "resource_type": "function", "region": "ap-south-1", "metadata": {"env_var_names": ["OPENAI_API_KEY"]}}
            ],
        },
    )
    assert ok.status_code == 200
    assert ok.json()["ingested_resources"] == 1

    # Authenticated runtime event ingestion
    ev_ok = client.post(
        "/api/v1/connectors/ingest/events",
        headers={"Authorization": f"Bearer {token}"},
        json={"events": [{"execution_id": "exec-sdk-1", "workload_id": "fn-1", "agent_id": "fn-1", "event_type": "tool_selected", "tool_name": "search_order"}]},
    )
    assert ev_ok.status_code == 200
    assert ev_ok.json()["ingested_events"] == 1

    # Revocation blocks subsequent calls
    rev = client.post(f"/api/v1/connectors/{cid}/revoke")
    assert rev.status_code == 200
    assert rev.json()["revoked"] is True
    after_rev = client.post(
        "/api/v1/connectors/ingest/discovery",
        headers={"Authorization": f"Bearer {token}"},
        json={"resources": []},
    )
    assert after_rev.status_code == 401


def test_10_to_13_frameworks_import_mappings_and_l0_l4_coverage(tmp_path):
    app = create_app(database_url=f"sqlite:///{tmp_path / 'fw.db'}")
    client = TestClient(app)

    fws = client.get("/api/v1/frameworks")
    assert fws.status_code == 200
    ids = {f["framework_id"]: f["version"] for f in fws.json()["items"]}
    assert ids["mitre-attack-enterprise"] == "20.1"
    assert ids["mitre-atlas"] == "2026.11"
    assert ids["owasp-llm-top10"] == "2026"
    assert ids["owasp-agentic-top10"] == "2026"

    # Import new version while preserving historical version
    imp = client.post(
        "/api/v1/frameworks/import",
        json={
            "framework_id": "mitre-atlas",
            "name": "MITRE ATLAS",
            "version": "2026.12",
            "source_url": "https://atlas.mitre.org/",
            "entries": [],
        },
    )
    assert imp.status_code == 200
    assert imp.json()["available_versions"] == ["2026.11", "2026.12"]

    # Run scenarios -> check mappings & L0-L4 coverage
    client.post("/api/v1/lab/scenarios/run-all")
    maps = client.get("/api/v1/frameworks/mappings")
    assert maps.status_code == 200
    assert maps.json()["total"] > 0

    cov = client.get("/api/v1/frameworks/coverage")
    assert cov.status_code == 200
    cov_data = cov.json()
    assert "cloudtrail" in cov_data["missing_telemetry"]
    assert any(c["level"] == "L4_Validated" for c in cov_data["cells"])


def test_14_and_15_cli_commands_and_control_room_views(tmp_path, capsys):
    assert cli_main(["configure", "--control-room-url", "http://127.0.0.1:8000", "--region", "ap-south-1"]) == 0
    out = capsys.readouterr().out
    assert '"configured": true' in out

    app = create_app(database_url=f"sqlite:///{tmp_path / 'ui.db'}")
    client = TestClient(app)
    js = client.get("/static/control_room.js").text
    assert "renderConnectors" in js
    assert "renderFrameworks" in js
    assert "renderCoverage" in js
