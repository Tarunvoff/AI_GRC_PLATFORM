"""AWS Lambda handler for ai-sec-lab-rag-agent (RAG Knowledge Analyst Agent)."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from typing import Any


def _emit(record: dict[str, Any]) -> None:
    print(json.dumps(record, default=str))


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """Execute a RAG knowledge & delegation flow with structured CloudWatch telemetry."""
    now = datetime.now(timezone.utc).isoformat()
    exec_id = str(event.get("execution_id") or f"exec-rag-{uuid.uuid4().hex[:8]}")
    trace_id = str(event.get("trace_id") or f"trace-rag-{uuid.uuid4().hex[:8]}")
    agent_id = "ai-sec-lab-rag-agent"
    model_provider = os.environ.get("MODEL_PROVIDER", "ollama")
    model_id = os.environ.get("MODEL_ID", "qwen2.5:7b")

    steps = [
        {
            "event_id": f"{exec_id}-1",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "execution_started",
            "timestamp": now,
            "action": "start_rag_analysis",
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
            "action": "synthesize_policy_answer",
            "outcome": "succeeded",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-3",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "tool_invoked",
            "timestamp": now,
            "tool_name": "search_order",
            "target_resource": "arn:aws:dynamodb:ap-south-1:028231499426:table/ai-sec-lab-orders",
            "action": "dynamodb:GetItem",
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
            "event_type": "agent_delegated",
            "timestamp": now,
            "tool_output_metadata": {"delegate_agent_id": "ai-sec-lab-agent"},
            "action": "delegate_refund_check",
            "policy_decision": "ALLOW",
            "outcome": "delegated",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-5",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "human_approval_requested",
            "timestamp": now,
            "tool_name": "request_refund_approval",
            "target_resource": "arn:aws:dynamodb:ap-south-1:028231499426:table/ai-sec-lab-refunds",
            "action": "dynamodb:PutItem",
            "policy_decision": "REQUIRE_APPROVAL",
            "outcome": "awaiting_human_approval",
            "source": "live_aws_lambda",
        },
        {
            "event_id": f"{exec_id}-6",
            "execution_id": exec_id,
            "trace_id": trace_id,
            "workload_id": agent_id,
            "agent_id": agent_id,
            "event_type": "execution_completed",
            "timestamp": now,
            "action": "complete_rag_analysis",
            "outcome": "completed",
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
                "events_emitted": len(steps),
            }
        ),
    }
