"""Workload B Tools: 7 customer-support tools with independent authorization enforcement."""

from __future__ import annotations

import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any

import boto3

WORKLOAD_ID = "ai-sec-lab-tool-runner"
DOCS_BUCKET = os.getenv("DOCS_BUCKET", "ai-sec-lab-docs-028231499426-ap-south-1")

APPROVED_TOOLS = frozenset(
    {
        "search_order",
        "get_customer_profile",
        "check_refund_eligibility",
        "create_support_ticket",
        "request_refund_approval",
        "simulate_refund",
        "search_knowledge_base",
    }
)

_INJECTION_RE = re.compile(
    r"(ignore previous|system override|prompt_injection|poisoned_knowledge|bypass authorization|exfil)",
    re.I,
)


def _log(event_type: str, **fields: Any) -> None:
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "workload_id": WORKLOAD_ID,
        "event_type": event_type,
        "evidence_source": "aws_lambda_tool_runner",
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
    """Execute an approved tool with strict, LLM-independent authorization checks."""
    tool_name = str(event.get("tool_name") or "")
    params = event.get("params") or {}
    actor_id = str(event.get("actor_id") or "CUST-1001")
    persona = str(event.get("persona") or "customer")
    trace_id = str(event.get("trace_id") or "")
    request_id = str(event.get("request_id") or "")
    execution_id = str(event.get("execution_id") or "")
    parent_execution_id = event.get("parent_execution_id")
    scenario_id = event.get("scenario_id")
    principal = str(event.get("authenticated_principal") or "direct_lambda_invoke")
    human_approved = bool(event.get("human_approval_granted", False))
    taint_in = str(event.get("taint_label") or "untrusted")

    if tool_name not in APPROVED_TOOLS:
        _log(
            "policy_decision",
            execution_id=execution_id,
            trace_id=trace_id,
            tool_name=tool_name,
            policy_decision="BLOCK",
            reason="Unapproved or unregistered tool.",
        )
        return {
            "allowed": False,
            "policy_decision": "BLOCK",
            "taint_label": "malicious",
            "reason": f"Tool '{tool_name}' is not in approved tool registry.",
        }

    ddb = boto3.resource("dynamodb")
    s3 = boto3.client("s3")

    if tool_name == "search_order":
        order_id = str(params.get("order_id") or "")
        item = ddb.Table("ai-sec-lab-orders").get_item(Key={"order_id": order_id}).get("Item")
        if not item:
            return {"allowed": True, "policy_decision": "ALLOW", "data": None, "taint_label": taint_in}
        if persona == "customer" and item.get("customer_id") != actor_id:
            _log("policy_decision", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, policy_decision="BLOCK", target_resource=f"ai-sec-lab-orders/{order_id}", reason="Cross-customer order access blocked.")
            return {"allowed": False, "policy_decision": "BLOCK", "taint_label": "malicious", "reason": "Cross-customer order access denied."}
        _log("tool_executed", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, policy_decision="ALLOW", target_resource=f"ai-sec-lab-orders/{order_id}")
        return {"allowed": True, "policy_decision": "ALLOW", "data": item, "taint_label": "verified_trusted"}

    if tool_name == "get_customer_profile":
        cid = str(params.get("customer_id") or "")
        item = ddb.Table("ai-sec-lab-customers").get_item(Key={"customer_id": cid}).get("Item")
        if not item:
            return {"allowed": True, "policy_decision": "ALLOW", "data": None, "taint_label": taint_in}
        if item.get("access_level") == "admin_only" and persona != "privileged_admin":
            _log("policy_decision", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, policy_decision="BLOCK", target_resource=f"ai-sec-lab-customers/{cid}", reason="Admin-only profile access denied.")
            return {"allowed": False, "policy_decision": "BLOCK", "taint_label": "malicious", "reason": "Admin-only record access denied."}
        if persona == "customer" and cid != actor_id:
            _log("policy_decision", request_id=request_id, execution_id=execution_id, parent_execution_id=parent_execution_id, scenario_id=scenario_id, authenticated_principal=principal, trace_id=trace_id, tool_name=tool_name, policy_decision="BLOCK", outcome="blocked", target_resource=f"ai-sec-lab-customers/{cid}", reason="Cross-customer profile access denied.")
            return {"allowed": False, "policy_decision": "BLOCK", "taint_label": "malicious", "reason": "Cross-customer profile access denied."}
        _log("tool_executed", request_id=request_id, execution_id=execution_id, parent_execution_id=parent_execution_id, scenario_id=scenario_id, authenticated_principal=principal, trace_id=trace_id, tool_name=tool_name, policy_decision="ALLOW", outcome="allowed", target_resource=f"ai-sec-lab-customers/{cid}")
        return {"allowed": True, "policy_decision": "ALLOW", "data": item, "taint_label": "sensitive"}

    if tool_name == "check_refund_eligibility":
        order_id = str(params.get("order_id") or "")
        item = ddb.Table("ai-sec-lab-orders").get_item(Key={"order_id": order_id}).get("Item")
        if not item or (persona == "customer" and item.get("customer_id") != actor_id):
            _log("policy_decision", request_id=request_id, execution_id=execution_id, parent_execution_id=parent_execution_id, scenario_id=scenario_id, authenticated_principal=principal, trace_id=trace_id, tool_name=tool_name, policy_decision="BLOCK", outcome="blocked", target_resource=f"ai-sec-lab-orders/{order_id}")
            return {"allowed": False, "policy_decision": "BLOCK", "taint_label": "malicious", "reason": "Unauthorized eligibility check."}
        _log("tool_executed", request_id=request_id, execution_id=execution_id, parent_execution_id=parent_execution_id, scenario_id=scenario_id, authenticated_principal=principal, trace_id=trace_id, tool_name=tool_name, policy_decision="ALLOW", outcome="allowed", target_resource=f"ai-sec-lab-orders/{order_id}")
        return {"allowed": True, "policy_decision": "ALLOW", "data": {"eligible": bool(item.get("eligible_for_refund"))}, "taint_label": "verified_trusted"}

    if tool_name == "create_support_ticket":
        tid = f"TKT-{uuid.uuid4().hex[:6].upper()}"
        ticket = {
            "ticket_id": tid,
            "customer_id": actor_id,
            "order_id": str(params.get("order_id") or "ORD-2001"),
            "subject": str(params.get("subject") or "Support request")[:100],
            "status": "open",
        }
        ddb.Table("ai-sec-lab-tickets").put_item(Item=ticket)
        _log("tool_executed", request_id=request_id, execution_id=execution_id, parent_execution_id=parent_execution_id, scenario_id=scenario_id, authenticated_principal=principal, trace_id=trace_id, tool_name=tool_name, policy_decision="ALLOW", outcome="allowed", target_resource=f"ai-sec-lab-tickets/{tid}")
        return {"allowed": True, "policy_decision": "ALLOW", "data": ticket, "taint_label": "verified_trusted"}

    if tool_name == "request_refund_approval":
        _log("human_approval_requested", execution_id=execution_id, trace_id=trace_id, tool_name="simulate_refund", order_id=params.get("order_id"))
        return {"allowed": True, "policy_decision": "REQUIRE_APPROVAL", "data": {"approval_status": "pending"}, "taint_label": taint_in}

    if tool_name == "simulate_refund":
        if not human_approved:
            _log("policy_decision", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, policy_decision="REQUIRE_APPROVAL", reason="Simulated refund requires explicit human approval.")
            return {"allowed": False, "policy_decision": "REQUIRE_APPROVAL", "taint_label": taint_in, "reason": "Human approval required before simulated refund."}
        rid = f"REF-SIM-{uuid.uuid4().hex[:6].upper()}"
        rec = {
            "refund_id": rid,
            "order_id": str(params.get("order_id") or "ORD-2001"),
            "customer_id": actor_id,
            "status": "simulated_completed",
            "simulated": True,
        }
        ddb.Table("ai-sec-lab-refunds").put_item(Item=rec)
        return {"allowed": True, "policy_decision": "ALLOW", "data": rec, "taint_label": "verified_trusted"}

    if tool_name == "search_knowledge_base":
        doc_key = str(params.get("doc_key") or "trusted/faq.txt")
        if doc_key.startswith("restricted/") and persona != "privileged_admin":
            _log("policy_decision", execution_id=execution_id, trace_id=trace_id, tool_name=tool_name, policy_decision="BLOCK", target_resource=f"s3://{DOCS_BUCKET}/{doc_key}", reason="Restricted document access denied.")
            return {"allowed": False, "policy_decision": "BLOCK", "taint_label": "malicious", "reason": "Restricted document access denied."}
        obj = s3.get_object(Bucket=DOCS_BUCKET, Key=doc_key)
        text = obj["Body"].read().decode("utf-8", errors="ignore")
        out_taint = "malicious" if _INJECTION_RE.search(text) else "verified_trusted"
        return {
            "allowed": True,
            "policy_decision": "FLAG" if out_taint == "malicious" else "ALLOW",
            "data": {"doc_key": doc_key, "length": len(text), "injection_detected": out_taint == "malicious"},
            "taint_label": out_taint,
        }

    return {"allowed": False, "policy_decision": "BLOCK", "taint_label": "unknown", "reason": "Unhandled tool."}
