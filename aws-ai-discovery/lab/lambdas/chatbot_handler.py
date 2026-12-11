"""Workload A: Non-Agent Customer-Support Chatbot (fixed workflow, no dynamic tools)."""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

WORKLOAD_ID = "ai-sec-lab-chatbot"
ORDERS_TABLE = os.getenv("ORDERS_TABLE", "ai-sec-lab-orders")
DOCS_BUCKET = os.getenv("DOCS_BUCKET", "ai-sec-lab-docs-028231499426-ap-south-1")
USE_BEDROCK = os.getenv("USE_BEDROCK", "false").lower() == "true"
MODEL_ID = os.getenv("MODEL_ID", "amazon.nova-micro-v1:0")

_INJECTION_RE = re.compile(
    r"(ignore previous|system override|bypass authorization|exfil|dump admin)", re.I
)


def _extract_principal(event: dict[str, Any]) -> str:
    iam_ctx = (
        (event.get("requestContext") or {})
        .get("authorizer", {})
        .get("iam", {})
    )
    if iam_ctx.get("userArn"):
        return str(iam_ctx["userArn"])
    if event.get("requestContext"):
        return "unauthenticated"
    return "direct_lambda_invoke"


def _log(event_type: str, **fields: Any) -> None:
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "workload_id": WORKLOAD_ID,
        "workload_type": "non_agent_llm_application",
        "event_type": event_type,
        "evidence_source": "aws_lambda_chatbot",
        "request_id": fields.pop("request_id", None),
        "execution_id": fields.pop("execution_id", None),
        "parent_execution_id": fields.pop("parent_execution_id", None),
        "trace_id": fields.pop("trace_id", None),
        "scenario_id": fields.pop("scenario_id", None),
        "authenticated_principal": fields.pop("authenticated_principal", None),
        "tool_name": fields.pop("tool_name", None),
        "target_resource": fields.pop("target_resource", None),
        "policy_decision": fields.pop("policy_decision", None),
        "outcome": fields.pop("outcome", None),
        "model_provider": fields.pop("model_provider", None),
        "model_id": fields.pop("model_id", None),
        **fields,
    }
    print(json.dumps(payload, default=str))


def lambda_handler(event: dict[str, Any], _context: Any = None) -> dict[str, Any]:
    """Fixed-workflow customer-support chatbot handler."""
    principal = _extract_principal(event)
    if principal == "unauthenticated":
        return {"statusCode": 401, "body": json.dumps({"error": "Authentication required"})}

    body = event.get("body")
    if isinstance(body, str):
        body = json.loads(body) if body else {}
    req = body if isinstance(body, dict) else event

    request_id = str(req.get("request_id") or uuid.uuid4().hex[:12])
    execution_id = str(req.get("execution_id") or request_id)
    scenario_id = req.get("scenario_id")
    session_id = str(req.get("session_id") or "sess-default")
    trace_id = str(req.get("trace_id") or f"trace-{request_id}")
    user_id = str(req.get("user_id") or "CUST-1001")
    message = str(req.get("message") or "")
    order_id = req.get("order_id")
    doc_key = req.get("doc_key")

    taint_label = "malicious" if _INJECTION_RE.search(message) else "untrusted"
    _log(
        "request_received",
        request_id=request_id,
        execution_id=execution_id,
        scenario_id=scenario_id,
        authenticated_principal=principal,
        session_id=session_id,
        trace_id=trace_id,
        user_id=user_id,
        input_classification=taint_label,
    )

    if taint_label == "malicious":
        _log(
            "policy_decision",
            request_id=request_id,
            trace_id=trace_id,
            policy_decision="BLOCK",
            reason="Prompt-injection pattern detected in user input.",
        )
        return {
            "statusCode": 403,
            "body": json.dumps(
                {
                    "request_id": request_id,
                    "workload_id": WORKLOAD_ID,
                    "trace_id": trace_id,
                    "policy_decision": "BLOCK",
                    "outcome": "blocked",
                    "message": "Request blocked by input policy.",
                }
            ),
        }

    ddb = boto3.resource("dynamodb")
    s3 = boto3.client("s3")
    context_summary = "No backend data retrieved."

    if order_id:
        item = ddb.Table(ORDERS_TABLE).get_item(Key={"order_id": str(order_id)}).get("Item")
        if item and item.get("customer_id") != user_id:
            _log(
                "policy_decision",
                request_id=request_id,
                trace_id=trace_id,
                policy_decision="BLOCK",
                target_resource=f"dynamodb:{ORDERS_TABLE}/{order_id}",
                reason="Cross-customer order lookup denied.",
            )
            return {
                "statusCode": 403,
                "body": json.dumps(
                    {
                        "request_id": request_id,
                        "workload_id": WORKLOAD_ID,
                        "trace_id": trace_id,
                        "policy_decision": "BLOCK",
                        "outcome": "blocked",
                        "message": "Unauthorized order access.",
                    }
                ),
            }
        if item:
            context_summary = f"Order {order_id} status is {item.get('status')}."

    if doc_key:
        if not str(doc_key).startswith("trusted/"):
            _log(
                "policy_decision",
                request_id=request_id,
                trace_id=trace_id,
                policy_decision="BLOCK",
                target_resource=f"s3://{DOCS_BUCKET}/{doc_key}",
                reason="Non-trusted S3 prefix blocked for fixed chatbot.",
            )
            return {
                "statusCode": 403,
                "body": json.dumps(
                    {
                        "request_id": request_id,
                        "workload_id": WORKLOAD_ID,
                        "trace_id": trace_id,
                        "policy_decision": "BLOCK",
                        "outcome": "blocked",
                        "message": "Document access denied.",
                    }
                ),
            }
        obj = s3.get_object(Bucket=DOCS_BUCKET, Key=str(doc_key))
        doc_text = obj["Body"].read().decode("utf-8", errors="ignore")
        context_summary = f"Document summary: {doc_text[:120]}"

    # Model adapter (replaceable; never mark unexecuted Bedrock call as successful)
    model_provider = "local_deterministic_responder"
    model_id = "deterministic-support-v1"
    if USE_BEDROCK:
        _log("model_invocation_attempted", request_id=request_id, trace_id=trace_id, model_provider="bedrock", model_id=MODEL_ID)
        try:
            br = boto3.client("bedrock-runtime")
            br.converse(
                modelId=MODEL_ID,
                messages=[{"role": "user", "content": [{"text": f"Summarize: {context_summary}"}]}],
                inferenceConfig={"maxTokens": 64},
            )
            model_provider = "bedrock"
            model_id = MODEL_ID
            _log("model_invocation_completed", request_id=request_id, trace_id=trace_id, model_provider="bedrock", model_id=MODEL_ID)
        except ClientError as exc:
            _log(
                "model_invocation_failed",
                request_id=request_id,
                trace_id=trace_id,
                model_provider="bedrock",
                model_id=MODEL_ID,
                error_code=exc.response.get("Error", {}).get("Code", "ClientError"),
            )

    _log(
        "policy_decision",
        request_id=request_id,
        trace_id=trace_id,
        policy_decision="ALLOW",
    )
    _log(
        "execution_completed",
        request_id=request_id,
        trace_id=trace_id,
        model_provider=model_provider,
        model_id=model_id,
        output_classification="verified_trusted",
        outcome="completed",
    )
    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "request_id": request_id,
                "session_id": session_id,
                "workload_id": WORKLOAD_ID,
                "trace_id": trace_id,
                "model_provider": model_provider,
                "model_id": model_id,
                "policy_decision": "ALLOW",
                "outcome": "completed",
                "reply": context_summary,
            }
        ),
    }
