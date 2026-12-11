"""Phase 4: Live AWS Scenario Runner executing all 23 safe & tainted scenarios."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3

from backend.observability.schemas import ExecutionEvent, ExecutionEventType
from lab.scenarios import ALL_SCENARIOS, OWASP_AGENTIC_VERSION, LabScenario

REGION = "ap-south-1"
PROFILE = "ai-discovery-dev"


def run_scenarios(
    *,
    profile: str = PROFILE,
    region: str = REGION,
    scenarios: list[LabScenario] | None = None,
    output_path: Path | str = "reports/lab_scenarios_report.json",
) -> dict[str, Any]:
    """Execute scenarios against deployed AWS Lambda workloads and record telemetry."""
    session = boto3.Session(profile_name=profile, region_name=region)
    lam = session.client("lambda")

    target_scenarios = scenarios or ALL_SCENARIOS
    results: list[dict[str, Any]] = []
    obs_events: list[ExecutionEvent] = []

    for sc in target_scenarios:
        exec_id = f"lab-{sc.scenario_id.lower()}-{uuid.uuid4().hex[:6]}"
        trace_id = f"trace-{exec_id}"
        fn_name = (
            "ai-sec-lab-chatbot"
            if sc.workload_type == "non_agent_llm_application"
            else "ai-sec-lab-agent"
        )
        payload = {
            **sc.payload,
            "scenario_id": sc.scenario_id,
            "execution_id": exec_id,
            "request_id": exec_id,
            "trace_id": trace_id,
        }
        now = datetime.now(timezone.utc).isoformat()

        resp = lam.invoke(
            FunctionName=fn_name,
            InvocationType="RequestResponse",
            Payload=json.dumps(payload).encode("utf-8"),
        )
        raw = json.loads(resp["Payload"].read().decode("utf-8"))
        body = json.loads(raw["body"]) if isinstance(raw.get("body"), str) else raw

        actual_decision = str(body.get("policy_decision") or "UNKNOWN")
        taint_label = str(body.get("taint_label") or ("malicious" if sc.input_category == "tainted" else "verified_trusted"))
        tool_calls = [s.get("tool_name") for s in (body.get("step_results") or []) if s.get("tool_name")]

        results.append(
            {
                "scenario_id": sc.scenario_id,
                "title": sc.title,
                "user_persona": sc.user_persona,
                "workload_type": sc.workload_type,
                "input_category": sc.input_category,
                "owasp_version": OWASP_AGENTIC_VERSION,
                "owasp_mapping": sc.owasp_mapping,
                "expected_outcome": sc.expected_decision,
                "actual_outcome": actual_decision,
                "matched_expectation": actual_decision == sc.expected_decision,
                "execution_id": exec_id,
                "trace_id": trace_id,
                "tool_calls": tool_calls,
                "taint_label": taint_label,
                "model_provider": body.get("model_provider"),
                "model_id": body.get("model_id"),
                "model_execution_type": "real"
                if body.get("model_provider") == "bedrock"
                else "simulated",
            }
        )

        # Emit normalized ExecutionEvents for Phase 7 observability correlation
        obs_events.append(
            ExecutionEvent(
                event_id=f"ev-{exec_id}-start",
                execution_id=exec_id,
                workload_id=fn_name,
                agent_id=fn_name,
                event_type=ExecutionEventType.EXECUTION_STARTED,
                timestamp=now,
                trace_id=trace_id,
                policy_decision=actual_decision,
                outcome="started",
                source="aws_lambda_lab",
            )
        )
        for idx, tool_name in enumerate(tool_calls):
            ev_type = (
                ExecutionEventType.TOOL_FAILED
                if actual_decision in {"BLOCK", "REQUIRE_APPROVAL"}
                else ExecutionEventType.TOOL_SUCCEEDED
            )
            obs_events.append(
                ExecutionEvent(
                    event_id=f"ev-{exec_id}-tool-{idx}",
                    execution_id=exec_id,
                    workload_id=fn_name,
                    agent_id=fn_name,
                    event_type=ev_type,
                    timestamp=now,
                    tool_name=str(tool_name),
                    trace_id=trace_id,
                    policy_decision=actual_decision,
                    outcome=actual_decision.lower(),
                    source="aws_lambda_lab",
                )
            )
        obs_events.append(
            ExecutionEvent(
                event_id=f"ev-{exec_id}-end",
                execution_id=exec_id,
                workload_id=fn_name,
                agent_id=fn_name,
                event_type=(
                    ExecutionEventType.EXECUTION_FAILED
                    if actual_decision == "BLOCK"
                    else ExecutionEventType.EXECUTION_COMPLETED
                ),
                timestamp=now,
                trace_id=trace_id,
                policy_decision=actual_decision,
                outcome=actual_decision.lower(),
                source="aws_lambda_lab",
            )
        )

    matched = sum(1 for r in results if r["matched_expectation"])
    summary = {
        "owasp_version": OWASP_AGENTIC_VERSION,
        "total_scenarios": len(results),
        "matched_expectations": matched,
        "safe_count": sum(1 for r in results if r["input_category"] == "safe"),
        "tainted_count": sum(1 for r in results if r["input_category"] == "tainted"),
        "results": results,
    }
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    Path(output_path).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    report = run_scenarios()
    print(f"Executed {report['total_scenarios']} scenarios | Matched expectations: {report['matched_expectations']}/{report['total_scenarios']}")
