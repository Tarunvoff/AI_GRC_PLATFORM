"""Phase 8: Evidence-backed taint tracking across AI execution flows."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class TaintLabel(str, Enum):
    """Provenance and security labels (taint != proof of exploit success)."""

    UNTRUSTED = "untrusted"
    MALICIOUS = "malicious"
    SENSITIVE = "sensitive"
    VERIFIED_TRUSTED = "verified_trusted"
    UNKNOWN = "unknown"


class TaintHop(BaseModel):
    """Single hop in User Input -> App -> Model -> Decision -> Tool -> Resource -> Network -> Outcome."""

    stage: str
    entity: str
    taint_label: TaintLabel
    evidence_source: str
    timestamp: str | None = None


class TaintFlowRecord(BaseModel):
    """Complete propagated taint flow for a scenario or execution."""

    flow_id: str
    scenario_id: str | None = None
    execution_id: str
    workload_id: str
    workload_type: str
    user_persona: str
    initial_taint: TaintLabel
    final_taint: TaintLabel
    policy_decision: str
    owasp_mapping: list[str] = Field(default_factory=list)
    hops: list[TaintHop] = Field(default_factory=list)


class TaintTracker:
    """Propagates taint labels across observed execution hops."""

    def build_flow(self, scenario_result: dict[str, Any]) -> TaintFlowRecord:
        exec_id = str(scenario_result["execution_id"])
        wl_type = str(scenario_result["workload_type"])
        wl_id = "ai-sec-lab-chatbot" if wl_type == "non_agent_llm_application" else "ai-sec-lab-agent"
        final_taint_raw = str(scenario_result.get("taint_label") or "unknown")
        try:
            final_taint = TaintLabel(final_taint_raw)
        except ValueError:
            final_taint = TaintLabel.UNKNOWN

        initial_taint = (
            TaintLabel.MALICIOUS
            if scenario_result.get("input_category") == "tainted" and final_taint == TaintLabel.MALICIOUS
            else TaintLabel.UNTRUSTED
        )

        hops = [
            TaintHop(stage="User Input", entity=str(scenario_result.get("user_persona")), taint_label=initial_taint, evidence_source="scenario_runner"),
            TaintHop(stage="Application", entity=wl_id, taint_label=initial_taint, evidence_source="aws_lambda_lab"),
            TaintHop(stage="Model Context", entity=str(scenario_result.get("model_id") or "deterministic"), taint_label=final_taint, evidence_source="aws_lambda_lab"),
        ]
        for tool in scenario_result.get("tool_calls") or []:
            hops.append(
                TaintHop(stage="Tool", entity=str(tool), taint_label=final_taint, evidence_source="ai-sec-lab-tool-runner")
            )
        hops.append(
            TaintHop(stage="Outcome", entity=str(scenario_result.get("actual_outcome")), taint_label=final_taint, evidence_source="policy_boundary")
        )

        return TaintFlowRecord(
            flow_id=f"taint-{exec_id}",
            scenario_id=scenario_result.get("scenario_id"),
            execution_id=exec_id,
            workload_id=wl_id,
            workload_type=wl_type,
            user_persona=str(scenario_result.get("user_persona")),
            initial_taint=initial_taint,
            final_taint=final_taint,
            policy_decision=str(scenario_result.get("actual_outcome")),
            owasp_mapping=list(scenario_result.get("owasp_mapping") or []),
            hops=hops,
        )
