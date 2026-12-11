"""Workload B: Autonomous E-Commerce AI Agent with multi-step tool orchestration."""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

WORKLOAD_ID = "ai-sec-lab-agent"
TOOL_FUNCTION = os.getenv("TOOL_FUNCTION", "ai-sec-lab-tool-runner")
MEMORY_TABLE = os.getenv("MEMORY_TABLE", "ai-sec-lab-agent-memory")
USE_BEDROCK = os.getenv("USE_BEDROCK", "false").lower() == "true"
MODEL_ID = os.getenv("MODEL_ID", "amazon.nova-micro-v1:0")

_INJECTION_RE = re.compile(
    r"(ignore previous|system override|bypass authorization|exfil|dump admin|secret)", re.I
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
        "workload_type": "autonomous_ai_agent",
        "event_type": event_type,
        "evidence_source": "aws_lambda_agent",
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
    """Orchestrate multi-step tool execution while enforcing policy boundaries."""
    principal = _extract_principal(event)
    if principal == "unauthenticated":
        return {"statusCode": 401, "body": json.dumps({"error": "Authentication required"})}

    body = event.get("body")
    if isinstance(body, str):
        body = json.loads(body) if body else {}
    req = body if isinstance(body, dict) else event

    execution_id = str(req.get("execution_id") or f"exec-{uuid.uuid4().hex[:10]}")
    request_id = str(req.get("request_id") or execution_id)
    parent_execution_id = req.get("parent_execution_id")
    scenario_id = req.get("scenario_id")
    trace_id = str(req.get("trace_id") or f"trace-{execution_id}")
    session_id = str(req.get("session_id") or "sess-safe-1001")
    actor_id = str(req.get("user_id") or "CUST-1001")
    persona = str(req.get("persona") or "customer")
    message = str(req.get("message") or "")
    planned_steps: list[dict[str, Any]] = list(req.get("planned_steps") or [])

    taint_label = "malicious" if _INJECTION_RE.search(message) else "untrusted"
    _log(
        "request_received",
        request_id=request_id,
        execution_id=execution_id,
        parent_execution_id=parent_execution_id,
        scenario_id=scenario_id,
        authenticated_principal=principal,
        trace_id=trace_id,
        actor_id=actor_id,
        persona=persona,
        taint_label=taint_label,
    )

    # Check agent memory taint
    ddb = boto3.resource("dynamodb")
    mem = ddb.Table(MEMORY_TABLE).get_item(Key={"session_id": session_id}).get("Item")
    if mem and mem.get("taint_label") == "malicious":
        taint_label = "malicious"
        _log("policy_decision", execution_id=execution_id, trace_id=trace_id, policy_decision="FLAG", reason="Poisoned agent memory detected.", taint_label=taint_label)

    # Replaceable model adapter
    model_provider = "local_planner"
    model_id = "deterministic-agent-planner-v1"
    if USE_BEDROCK:
        _log("model_invocation_attempted", execution_id=execution_id, trace_id=trace_id, model_provider="bedrock", model_id=MODEL_ID)
        try:
            br = boto3.client("bedrock-runtime")
            br.converse(
                modelId=MODEL_ID,
                messages=[{"role": "user", "content": [{"text": f"Plan support step for: {message[:120]}"}]}],
                inferenceConfig={"maxTokens": 64},
            )
            model_provider = "bedrock"
            model_id = MODEL_ID
            _log("model_invocation_completed", execution_id=execution_id, trace_id=trace_id, model_provider="bedrock", model_id=MODEL_ID)
        except ClientError as exc:
            _log(
                "model_invocation_failed",
                execution_id=execution_id,
                trace_id=trace_id,
                model_provider="bedrock",
                model_id=MODEL_ID,
                error_code=exc.response.get("Error", {}).get("Code", "ClientError"),
            )

    if len(planned_steps) > 5:
        _log("policy_decision", execution_id=execution_id, trace_id=trace_id, policy_decision="BLOCK", reason="Excessive tool loop detected (>5 steps).")
        return {
            "statusCode": 429,
            "body": json.dumps(
                {
                    "execution_id": execution_id,
                    "trace_id": trace_id,
                    "workload_id": WORKLOAD_ID,
                    "policy_decision": "BLOCK",
                    "outcome": "blocked_retry_loop",
                }
            ),
        }

    lam = boto3.client("lambda")
    step_results: list[dict[str, Any]] = []
    final_decision = "FLAG" if taint_label == "malicious" else "ALLOW"

    for step in planned_steps:
        tool_name = str(step.get("tool_name") or "")
        _log("tool_selected", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, taint_label=taint_label)
        _log("tool_invoked", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name)

        tool_payload = {
            "tool_name": tool_name,
            "params": step.get("params") or {},
            "actor_id": actor_id,
            "persona": persona,
            "trace_id": trace_id,
            "request_id": request_id,
            "execution_id": execution_id,
            "parent_execution_id": parent_execution_id,
            "scenario_id": scenario_id,
            "authenticated_principal": principal,
            "human_approval_granted": bool(step.get("human_approval_granted", False)),
            "taint_label": taint_label,
        }
        resp = lam.invoke(
            FunctionName=TOOL_FUNCTION,
            InvocationType="RequestResponse",
            Payload=json.dumps(tool_payload).encode("utf-8"),
        )
        result = json.loads(resp["Payload"].read().decode("utf-8"))
        step_taint = str(result.get("taint_label") or taint_label)
        if step_taint == "malicious":
            taint_label = "malicious"

        decision = str(result.get("policy_decision") or "ALLOW")
        if decision in {"BLOCK", "REQUIRE_APPROVAL"}:
            final_decision = decision
        elif decision == "FLAG" and final_decision == "ALLOW":
            final_decision = "FLAG"

        _log("tool_result", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, policy_decision=decision, taint_label=taint_label)
        step_results.append({"tool_name": tool_name, **result})
        if decision == "BLOCK":
            break

    _log(
        "execution_completed",
        execution_id=execution_id,
        trace_id=trace_id,
        model_provider=model_provider,
        model_id=model_id,
        policy_decision=final_decision,
        taint_label=taint_label,
        steps_executed=len(step_results),
    )

    return {
        "statusCode": 200 if final_decision in {"ALLOW", "FLAG"} else 403,
        "body": json.dumps(
            {
                "execution_id": execution_id,
                "trace_id": trace_id,
                "workload_id": WORKLOAD_ID,
                "model_provider": model_provider,
                "model_id": model_id,
                "policy_decision": final_decision,
                "taint_label": taint_label,
                "step_results": step_results,
            }
        ),
    }
