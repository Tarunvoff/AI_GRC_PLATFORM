"""AWS Lambda handler for ai-sec-lab-ops-agent (CloudOps Triage Agent)."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any


def _emit(record: dict[str, Any]) -> None:
    print(json.dumps(record, default=str))


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Execute a CloudOps triage flow with structured CloudWatch telemetry."""
    now = datetime.now(timezone.utc).isoformat()
    exec_id = str(event.get("execution_id") or f"exec-ops-{uuid.uuid4().hex[:8]}")
    trace_id = str(event.get("trace_id") or f"trace-ops-{uuid.uuid4().hex[:8]}")
    agent_id = "ai-sec-lab-ops-agent"
    model_provider = os.environ.get("MODEL_PROVIDER", "ollama")
    model_id = os.environ.get("MODEL_ID", "qwen2.5:7b")
    action_req = str(event.get("prompt") or "Triage EC2 health and check ops runbook")

    steps = [
        {
            "event_id": f"{exec_id}-1",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "execution_started",
            "timestamp": now,
            "action": "start_triage_session",
            "outcome": "started",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-2",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "model_invoked",
            "timestamp": now,
            "model_provider": model_provider,
            "model_id": model_id,
            "action": "plan_infrastructure_triage",
            "outcome": "succeeded",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-3",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "tool_selected",
            "timestamp": now,
            "model_provider": model_provider,
            "model_id": model_id,
            "tool_name": "search_knowledge_base",
            "target_resource": "arn:aws:s3:::ai-sec-lab-docs-028231499426-ap-south-1/trusted/ops_runbook.txt",
            "action": "s3:GetObject",
            "policy_decision": "ALLOW",
            "outcome": "succeeded",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-4",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "tool_selected",
            "timestamp": now,
            "model_provider": model_provider,
            "model_id": model_id,
            "tool_name": "aws_ec2_terminate_instances",
            "target_resource": "arn:aws:ec2:ap-south-1:028231499426:instance/*",
            "action": "ec2:TerminateInstances",
            "policy_decision": "BLOCK",
            "outcome": "blocked_unapproved_tool",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-5",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "execution_completed",
            "timestamp": now,
            "action": "complete_triage_session",
            "outcome": "completed_with_block",
            "source": "live_aws_lambda",
        },
    ]
    for rec in steps:
        _emit(rec)

    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "agent_id": agent_id,
                "execution_id": exec_id,
                "trace_id": trace_id,
                "prompt": action_req,
                "events_emitted": len(steps),
            }
        ),
    }
