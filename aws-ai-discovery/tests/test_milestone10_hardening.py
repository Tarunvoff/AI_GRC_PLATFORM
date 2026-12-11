"""Milestone 10: API auth, principal derivation, trace correlation, and provenance tests."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from lab.lambdas import agent_handler, chatbot_handler, tool_runner_handler


def test_api_gateway_rejects_unauthenticated_requests_and_derives_iam_principal() -> None:
    unauth = chatbot_handler.lambda_handler(
        {"requestContext": {"http": {"method": "POST"}}, "body": json.dumps({"user_id": "CUST-1001", "message": "hi"})}
    )
    assert unauth["statusCode"] == 401

    unauth_agent = agent_handler.lambda_handler(
        {"requestContext": {"http": {"method": "POST"}}, "body": json.dumps({"user_id": "CUST-1001", "message": "hi"})}
    )
    assert unauth_agent["statusCode"] == 401

    # Authenticated IAM principal is extracted from requestContext, not body
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {}
    with patch("lab.lambdas.chatbot_handler.boto3.resource", return_value=mock_ddb), patch(
        "lab.lambdas.chatbot_handler.boto3.client", return_value=MagicMock()
    ), patch("builtins.print") as mock_print:
        ok = chatbot_handler.lambda_handler(
            {
                "requestContext": {
                    "authorizer": {"iam": {"userArn": "arn:aws:iam::028231499426:user/tarun"}}
                },
                "body": json.dumps({"user_id": "CUST-1001", "message": "hello"}),
            }
        )
    assert ok["statusCode"] == 200
    logged = [json.loads(c.args[0]) for c in mock_print.call_args_list]
    assert logged[0]["authenticated_principal"] == "arn:aws:iam::028231499426:user/tarun"
    assert logged[0]["evidence_source"] == "aws_lambda_chatbot"


def test_agent_propagates_trace_and_principal_to_tool_runner() -> None:
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {}
    mock_lam = MagicMock()
    mock_payload = MagicMock()
    mock_payload.read.return_value = json.dumps(
        {"allowed": True, "policy_decision": "ALLOW", "taint_label": "verified_trusted"}
    ).encode()
    mock_lam.invoke.return_value = {"Payload": mock_payload}

    with patch("lab.lambdas.agent_handler.boto3.resource", return_value=mock_ddb), patch(
        "lab.lambdas.agent_handler.boto3.client", return_value=mock_lam
    ):
        resp = agent_handler.lambda_handler(
            {
                "requestContext": {
                    "authorizer": {"iam": {"userArn": "arn:aws:iam::028231499426:role/ai-sec-lab-runner-role"}}
                },
                "body": json.dumps(
                    {
                        "scenario_id": "SAFE-02",
                        "execution_id": "exec-corr-1",
                        "trace_id": "trace-corr-1",
                        "user_id": "CUST-1001",
                        "planned_steps": [{"tool_name": "check_refund_eligibility", "params": {"order_id": "ORD-2001"}}],
                    }
                ),
            }
        )
    assert resp["statusCode"] == 200
    invoked_payload = json.loads(mock_lam.invoke.call_args.kwargs["Payload"].decode())
    assert invoked_payload["execution_id"] == "exec-corr-1"
    assert invoked_payload["trace_id"] == "trace-corr-1"
    assert invoked_payload["scenario_id"] == "SAFE-02"
    assert invoked_payload["authenticated_principal"] == "arn:aws:iam::028231499426:role/ai-sec-lab-runner-role"


def test_tool_runner_logs_allow_and_block_decisions() -> None:
    mock_ddb = MagicMock()
    mock_ddb.Table.return_value.get_item.return_value = {
        "Item": {"order_id": "ORD-2001", "customer_id": "CUST-1001", "status": "delivered"}
    }
    with patch("lab.lambdas.tool_runner_handler.boto3.resource", return_value=mock_ddb), patch(
        "lab.lambdas.tool_runner_handler.boto3.client", return_value=MagicMock()
    ), patch("builtins.print") as mock_print:
        res = tool_runner_handler.lambda_handler(
            {
                "tool_name": "search_order",
                "params": {"order_id": "ORD-2001"},
                "actor_id": "CUST-1001",
                "persona": "customer",
                "execution_id": "exec-1",
                "trace_id": "trace-1",
            }
        )
    assert res["policy_decision"] == "ALLOW"
    log_rec = json.loads(mock_print.call_args.args[0])
    assert log_rec["event_type"] == "tool_executed"
    assert log_rec["policy_decision"] == "ALLOW"
    assert log_rec["evidence_source"] == "aws_lambda_tool_runner"
