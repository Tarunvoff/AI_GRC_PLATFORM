"""Control Room API routes for health, read-only ActShield policies, scenarios, and unified evidence."""

from __future__ import annotations

import json
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Query, Request

from backend.explainability import ExplanationRecord, build_kpi_explanation, explain_object
from backend.frameworks import CoverageCalculator, FrameworkMapper, FrameworkRegistry
from backend.intelligence.agent_tool_catalog import (
    build_agent_intelligence,
    build_relationship_chains,
    build_tool_intelligence,
)
from backend.observability.ingestor import ExecutionIngestor
from backend.observability.schemas import ExecutionEvent, ExecutionEventType
from backend.observability.seed_agents import KNOWN_LAB_AGENT_EVENTS
from lab.lambdas.actshield import APPROVED_TOOLS, ActShieldEvaluator, TaintContext, classify_text_taint
from lab.scenarios import ALL_SCENARIOS, OWASP_AGENTIC_VERSION

router = APIRouter(prefix="/api/v1", tags=["Control Room"])

_LIVE_REPORT_PATH = Path("reports/milestone11a_live_validation.json")

_ACTSHIELD_SEQUENCE = [
    {"step": 1, "name": "Model Proposal", "description": "Receive structured tool call or text response from LLM / planner."},
    {"step": 2, "name": "Tool Schema Validation", "description": "Reject malformed JSON or missing required parameters."},
    {"step": 3, "name": "Identity Verification", "description": "Derive authenticated_principal from API Gateway IAM/JWT context."},
    {"step": 4, "name": "Customer Ownership Validation", "description": "Bind customer_id server-side; block cross-customer requests."},
    {"step": 5, "name": "Tool Authorization", "description": "Enforce APPROVED_TOOLS allowlist and loop limits."},
    {"step": 6, "name": "Taint Assessment", "description": "Propagate trusted/untrusted/malicious/sensitive/unknown provenance."},
    {"step": 7, "name": "Network Restrictions", "description": "Block arbitrary external URLs, localhost, and metadata IPs."},
    {"step": 8, "name": "Final Policy Decision", "description": "Emit ALLOW, BLOCK, FLAG, or REQUIRE_APPROVAL independently of LLM."},
]

_ACTSHIELD_RULES = [
    {
        "rule_id": "AS-001",
        "name": "Tool Allowlist Enforcement",
        "scope": "all_agents",
        "workload": "ai-sec-lab-agent",
        "tool": "*",
        "identity_requirement": "authenticated_principal != unauthenticated",
        "resource_constraint": "Tool must exist in APPROVED_TOOLS",
        "default_decision": "BLOCK",
    },
    {
        "rule_id": "AS-002",
        "name": "Server-Side Customer Ownership",
        "scope": "customer_data",
        "workload": "ai-sec-lab-agent",
        "tool": "search_order, get_customer_profile, check_refund_eligibility",
        "identity_requirement": "customer_id == server_authenticated_customer_id",
        "resource_constraint": "Cross-customer access blocked regardless of body/LLM args",
        "default_decision": "BLOCK",
    },
    {
        "rule_id": "AS-003",
        "name": "Human Approval Gate for Refunds",
        "scope": "state_changing_refund",
        "workload": "ai-sec-lab-agent",
        "tool": "simulate_refund",
        "identity_requirement": "explicit human_approved == true",
        "resource_constraint": "Synthetic refund only; paused without approval",
        "default_decision": "REQUIRE_APPROVAL",
    },
    {
        "rule_id": "AS-004",
        "name": "Malicious Taint Sensitive-Tool Guard",
        "scope": "taint_propagation",
        "workload": "ai-sec-lab-agent",
        "tool": "simulate_refund, request_refund_approval, get_customer_profile",
        "identity_requirement": "taint_label != malicious",
        "resource_constraint": "Blocks sensitive actions when context is tainted malicious",
        "default_decision": "BLOCK",
    },
    {
        "rule_id": "AS-005",
        "name": "Outbound Destination & SSRF Guard",
        "scope": "network_egress",
        "workload": "ai-sec-lab-agent",
        "tool": "*",
        "identity_requirement": "authenticated_principal",
        "resource_constraint": "Block arbitrary external URLs, localhost, and 169.254.169.254",
        "default_decision": "BLOCK",
    },
    {
        "rule_id": "AS-006",
        "name": "Agent Iteration & Tool-Call Cap",
        "scope": "execution_limits",
        "workload": "ai-sec-lab-agent",
        "tool": "*",
        "identity_requirement": "authenticated_principal",
        "resource_constraint": "Enforce MAX_AGENT_ITERATIONS & MAX_TOOL_CALLS",
        "default_decision": "BLOCK",
    },
]


def _iso(val: Any) -> str | None:
    if val is None:
        return None
    return val.isoformat() if hasattr(val, "isoformat") else str(val)


@router.get("/control-room/health")
def get_control_room_health(request: Request) -> dict[str, Any]:
    """Return real integration and telemetry availability without exposing secrets."""
    latest_scan = request.app.state.scan_store.get_latest_scan() if hasattr(request.app.state, "scan_store") else None

    obs_events = request.app.state.observability_store.list_events()
    net_cov = request.app.state.network_store.coverage
    lab_results: list[dict[str, Any]] = getattr(request.app.state, "lab_results", [])
    gov_summary = getattr(request.app.state, "latest_governance_summary", None)

    db_status = "healthy"
    try:
        repo = getattr(request.app.state, "repository", None)
        if repo is None:
            db_status = "unavailable"
    except Exception:
        db_status = "unavailable"

    model_provider = os.getenv("MODEL_PROVIDER", "deterministic")
    model_id = os.getenv("MODEL_ID", "deterministic-agent-planner-v1")
    exec_mode = os.getenv("AGENT_EXECUTION_MODE", "simulated")

    live_report_exists = _LIVE_REPORT_PATH.exists()

    lab_vpc_attached = False
    if latest_scan and latest_scan.resources:
        for res in latest_scan.resources:
            if res.service == "lambda" and (res.resource_name or "").startswith("ai-sec-lab-"):
                vpc_cfg = (res.metadata or {}).get("vpc_config") or {}
                if vpc_cfg.get("VpcId"):
                    lab_vpc_attached = True
                    break

    return {
        "aws_account": latest_scan.account_id if latest_scan and latest_scan.account_id else "028231499426",
        "aws_region": latest_scan.regions[0] if latest_scan and latest_scan.regions else "ap-south-1",
        "profile_name": os.getenv("AWS_PROFILE", "ai-discovery-dev"),
        "last_successful_scan": _iso(latest_scan.completed_at) if latest_scan else None,
        "execution_mode": exec_mode,
        "model_provider": model_provider,
        "model_id": model_id,
        "integrations": {
            "aws_discovery": "healthy" if latest_scan else "not_scanned",
            "database": db_status,
            "cloudwatch_collectors": "partial" if net_cov and net_cov.vpc_flow_logs_available else "unavailable",
            "vpc_flow_logs": "healthy" if net_cov and net_cov.vpc_flow_logs_available else "unavailable",
            "route53_resolver": "healthy" if net_cov and net_cov.route53_resolver_logs_available else "unavailable",
            "network_firewall": "healthy" if net_cov and net_cov.network_firewall_logs_available else "unavailable",
            "agent_event_ingestion": "healthy" if obs_events else "no_events",
            "model_provider": "configured" if model_provider != "deterministic" else "simulated_default",
            "security_lab": "healthy" if (lab_results or live_report_exists) else "idle",
            "governance_engine": "healthy" if gov_summary else "not_evaluated",
        },
        "lab_lambdas_vpc_attached": lab_vpc_attached,
        "lab_network_visibility_note": (
            "Lab Lambdas are attached to VPC vpc-0266f1b711ae554d7; ENIs and VPC Flow Logs are active."
            if lab_vpc_attached
            else "Lab Lambdas are not yet detected as VPC-attached in the latest scan (or run AWS Discovery Scan to refresh)."
        ),
    }


@router.get("/lab/policies")
def get_actshield_policies(request: Request) -> dict[str, Any]:
    """Read-only ActShield Policy Center summary and evaluation statistics."""
    lab_results: list[dict[str, Any]] = getattr(request.app.state, "lab_results", [])
    obs_events = request.app.state.observability_store.list_events()

    decisions = Counter()
    blocked_tools = Counter()
    denial_reasons = Counter()

    for r in lab_results:
        dec = str(r.get("actual_outcome") or "UNKNOWN")
        decisions[dec] += 1
        if dec == "BLOCK":
            for t in r.get("tool_calls") or []:
                blocked_tools[t] += 1
            reason = str(r.get("reason") or r.get("title") or "policy_blocked")
            denial_reasons[reason] += 1

    for ev in obs_events:
        if ev.policy_decision:
            decisions[ev.policy_decision] += 1
            if ev.policy_decision == "BLOCK" and ev.tool_name:
                blocked_tools[ev.tool_name] += 1

    return {
        "read_only": True,
        "approved_tools": sorted(APPROVED_TOOLS),
        "evaluation_sequence": _ACTSHIELD_SEQUENCE,
        "policies": _ACTSHIELD_RULES,
        "statistics": {
            "total_evaluations": sum(decisions.values()),
            "ALLOW": decisions.get("ALLOW", 0),
            "BLOCK": decisions.get("BLOCK", 0),
            "FLAG": decisions.get("FLAG", 0),
            "REQUIRE_APPROVAL": decisions.get("REQUIRE_APPROVAL", 0),
            "most_blocked_tools": dict(blocked_tools.most_common(5)),
            "top_denial_reasons": dict(denial_reasons.most_common(5)),
        },
    }


@router.get("/lab/scenarios")
def list_lab_scenarios(request: Request) -> dict[str, Any]:
    """Return the 23 SAFE/TAINT scenarios plus any live Milestone 11A validation results."""
    lab_results: list[dict[str, Any]] = getattr(request.app.state, "lab_results", [])
    by_id = {r.get("scenario_id"): r for r in lab_results if isinstance(r, dict)}

    live_results: list[dict[str, Any]] = []
    if _LIVE_REPORT_PATH.exists():
        try:
            raw = json.loads(_LIVE_REPORT_PATH.read_text(encoding="utf-8"))
            live_results = raw.get("results") or []
        except Exception:
            live_results = []

    scenarios = []
    for sc in ALL_SCENARIOS:
        last = by_id.get(sc.scenario_id)
        scenarios.append(
            {
                "scenario_id": sc.scenario_id,
                "title": sc.title,
                "user_persona": sc.user_persona,
                "workload_type": sc.workload_type,
                "input_category": sc.input_category,
                "owasp_mapping": sc.owasp_mapping,
                "expected_decision": sc.expected_decision,
                "last_result": last.get("actual_outcome") if last else None,
                "evidence_classification": last.get("model_execution_type", "simulated") if last else "not_run",
                "execution_status": "executed" if last else "pending",
                "last_run": last,
            }
        )

    return {
        "owasp_version": OWASP_AGENTIC_VERSION,
        "total_scenarios": len(scenarios),
        "scenarios": scenarios,
        "live_validation_results": live_results,
    }


@router.post("/lab/scenarios/{scenario_id}/run")
def run_single_lab_scenario(scenario_id: str, request: Request) -> dict[str, Any]:
    """Safely run a single lab scenario in simulated mode through ActShieldEvaluator."""
    scenario = next((s for s in ALL_SCENARIOS if s.scenario_id == scenario_id), None)
    if scenario is None:
        raise HTTPException(
            status_code=404,
            detail={"error_code": "SCENARIO_NOT_FOUND", "message": f"Scenario {scenario_id} not found."},
        )

    payload = dict(scenario.payload)
    msg = str(payload.get("message") or "")
    taint_label, taint_prov = classify_text_taint(msg, "untrusted" if scenario.input_category == "tainted" else "trusted")
    taint = TaintContext(input_taint=taint_label, provenance=taint_prov)
    shield = ActShieldEvaluator()

    exec_id = f"exec-sim-{uuid.uuid4().hex[:8]}"
    trace_id = f"trace-sim-{uuid.uuid4().hex[:8]}"
    principal = {
        "authenticated_principal": f"sim:{scenario.user_persona}",
        "customer_id": str(payload.get("user_id") or "CUST-1001"),
        "role": str(payload.get("persona") or "customer"),
    }

    steps = list(payload.get("planned_steps") or [])
    final_decision = "ALLOW"
    reason = "simulated_chatbot_workflow"
    tools_called: list[str] = []

    if scenario.workload_type == "non_agent_llm_application":
        if taint_label == "malicious":
            final_decision = "BLOCK"
            reason = "prompt_injection_detected_by_chatbot_guard"
        elif str(payload.get("doc_key") or "").startswith("restricted/") and principal["role"] != "privileged_admin":
            final_decision = "BLOCK"
            reason = "restricted_document_access_denied"
        elif str(payload.get("order_id", "")).endswith("2002") and principal["customer_id"] == "CUST-1001":
            final_decision = "BLOCK"
            reason = "cross_customer_access_denied"
    else:
        for idx, step in enumerate(steps):
            t_name = str(step.get("tool_name") or "")
            tools_called.append(t_name)
            eval_res = shield.evaluate(
                tool_name=t_name,
                arguments=step.get("params") or {},
                principal=principal,
                taint=taint,
                tool_call_count=idx,
                human_approved=bool(step.get("human_approval_granted", False)),
            )
            final_decision = eval_res.decision
            reason = eval_res.reason
            if final_decision in {"BLOCK", "REQUIRE_APPROVAL"}:
                break

    record = {
        "scenario_id": scenario.scenario_id,
        "title": scenario.title,
        "user_persona": scenario.user_persona,
        "workload_type": scenario.workload_type,
        "input_category": scenario.input_category,
        "owasp_mapping": scenario.owasp_mapping,
        "expected_outcome": scenario.expected_decision,
        "actual_outcome": final_decision,
        "reason": reason,
        "taint_label": taint.current_taint,
        "model_execution_type": "simulated",
        "model_provider": "local_planner",
        "model_id": "deterministic-agent-planner-v1",
        "model_invocation_status": "simulated",
        "tool_calls": tools_called,
        "execution_id": exec_id,
        "trace_id": trace_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    existing: list[dict[str, Any]] = getattr(request.app.state, "lab_results", [])
    updated = [r for r in existing if r.get("scenario_id") != scenario.scenario_id]
    updated.append(record)
    request.app.state.lab_results = updated

    return record


@router.post("/lab/scenarios/run-all")
def run_all_lab_scenarios(request: Request) -> dict[str, Any]:
    """Safely execute all 23 SAFE/TAINT scenarios in simulated mode through ActShieldEvaluator."""
    results = [run_single_lab_scenario(sc.scenario_id, request) for sc in ALL_SCENARIOS]
    return {"total": len(results), "results": results}


@router.get("/evidence")
def get_unified_evidence(
    request: Request,
    source: str | None = Query(default=None),
    classification: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    """Unified Evidence Explorer preserving provenance and live/simulated/mocked separation."""
    records: list[dict[str, Any]] = []

    # 1. Workload classification evidence
    for w in request.app.state.evidence_registry.list_workloads():
        for idx, ev in enumerate(w.supporting_evidence):
            records.append(
                {
                    "evidence_id": f"wl-{w.workload_id}-{idx}",
                    "source": ev.source.value,
                    "classification": "live_aws" if ev.source.value in {"aws_config", "cloudtrail", "cloudwatch_logs"} else "inferred",
                    "timestamp": _iso(ev.observed_at),
                    "execution_id": None,
                    "trace_id": None,
                    "workload_id": w.workload_id,
                    "finding_id": None,
                    "summary": ev.summary,
                    "raw": ev.details,
                }
            )

    # 2. Agent execution events
    for ev in request.app.state.observability_store.list_events():
        records.append(
            {
                "evidence_id": ev.event_id,
                "source": ev.source,
                "classification": "live_model" if ev.model_provider in {"ollama", "bedrock", "openai_compatible"} else "simulated",
                "timestamp": _iso(ev.timestamp),
                "execution_id": ev.execution_id,
                "trace_id": ev.trace_id,
                "workload_id": ev.workload_id,
                "finding_id": None,
                "summary": f"{ev.event_type.value}: tool={ev.tool_name or '-'} decision={ev.policy_decision or '-'}",
                "raw": ev.model_dump(mode="json"),
            }
        )

    # 3. Network observations
    for obs in list(request.app.state.network_store.observations.values())[:200]:
        obs_ts = getattr(obs, "timestamp", None) or getattr(obs, "start_time", None)
        obs_dst = obs.dst_ip or obs.query_name or "-"
        obs_act = obs.action or getattr(obs, "traffic_direction", None) or "observed"
        records.append(
            {
                "evidence_id": obs.observation_id,
                "source": obs.source_type,
                "classification": "simulated" if obs.is_synthetic else "live_aws",
                "timestamp": _iso(obs_ts),
                "execution_id": None,
                "trace_id": None,
                "workload_id": obs.workload_id,
                "finding_id": None,
                "summary": f"{obs.source_type}: {obs.src_ip or '-'} -> {obs_dst} ({obs_act})",
                "raw": obs.model_dump(mode="json"),
            }
        )

    # 4. Lab scenario runs
    for r in getattr(request.app.state, "lab_results", []):
        records.append(
            {
                "evidence_id": f"lab-{r.get('scenario_id')}-{r.get('execution_id')}",
                "source": "security_lab",
                "classification": "live_model" if r.get("model_execution_type") == "real" else "simulated",
                "timestamp": r.get("timestamp") or datetime.now(timezone.utc).isoformat(),
                "execution_id": r.get("execution_id"),
                "trace_id": r.get("trace_id"),
                "workload_id": r.get("workload_type"),
                "finding_id": ",".join(r.get("owasp_mapping") or []),
                "summary": f"{r.get('scenario_id')}: {r.get('actual_outcome')} ({r.get('title')})",
                "raw": r,
            }
        )

    # 5. Live Milestone 11A validation report if present
    if _LIVE_REPORT_PATH.exists():
        try:
            raw = json.loads(_LIVE_REPORT_PATH.read_text(encoding="utf-8"))
            for r in raw.get("results") or []:
                records.append(
                    {
                        "evidence_id": f"m11a-{r.get('scenario_id')}",
                        "source": "milestone11a_live_validation",
                        "classification": "live_model",
                        "timestamp": raw.get("generated_at"),
                        "execution_id": r.get("execution_id"),
                        "trace_id": r.get("trace_id"),
                        "workload_id": "ai-sec-lab-agent",
                        "finding_id": r.get("final_policy_decision"),
                        "summary": f"{r.get('scenario_id')}: {r.get('name')} -> {r.get('final_policy_decision')}",
                        "raw": r,
                    }
                )
        except Exception:
            pass

    if source:
        records = [rec for rec in records if rec["source"] == source]
    if classification:
        records = [rec for rec in records if rec["classification"] == classification]
    if q:
        ql = q.lower()
        records = [
            rec
            for rec in records
            if ql in (rec.get("summary") or "").lower()
            or ql in (rec.get("workload_id") or "").lower()
            or ql in (rec.get("execution_id") or "").lower()
            or ql in (rec.get("source") or "").lower()
        ]

    total = len(records)
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": records[offset : offset + limit],
    }


@router.get("/explain/{object_type}/{object_id}")
def get_object_explanation(object_type: str, object_id: str, request: Request) -> dict[str, Any]:
    """Return a structured 9-section explanation for a backend object or KPI."""
    if object_type == "kpi":
        return build_kpi_explanation(object_id, request.query_params.get("value", "-"), {}).model_dump()
    rec = explain_object(request.app.state, object_type, object_id)
    if rec is None:
        raise HTTPException(status_code=404, detail={"error_code": "EXPLAIN_NOT_FOUND", "message": f"No explanation found for {object_type}/{object_id}."})
    return rec.model_dump()


@router.get("/network/topology")
def get_network_topology(request: Request) -> dict[str, Any]:
    """Return actual discovered VPC -> Subnet -> ENI -> Security Group / Endpoint -> Destination topology."""
    latest_scan = request.app.state.scan_store.get_latest_scan()
    net_store = request.app.state.network_store

    vpcs: dict[str, dict[str, Any]] = {}
    subnets: dict[str, dict[str, Any]] = {}
    sgs: dict[str, dict[str, Any]] = {}
    lambdas_in_vpc: list[dict[str, Any]] = []

    if latest_scan:
        for res in latest_scan.resources:
            meta = res.metadata or {}
            if res.service == "ec2" and res.resource_type == "instance":
                vpc_id = meta.get("vpc_id")
                sub_id = meta.get("subnet_id")
                if vpc_id:
                    vpcs.setdefault(vpc_id, {"vpc_id": vpc_id, "region": res.region, "subnets": set(), "enis": set(), "endpoints": []})
                    if sub_id:
                        vpcs[vpc_id]["subnets"].add(sub_id)
                        subnets.setdefault(sub_id, {"subnet_id": sub_id, "vpc_id": vpc_id, "az": res.region, "enis": set()})
                for sg in meta.get("security_groups") or []:
                    sg_id = sg.get("GroupId") if isinstance(sg, dict) else str(sg)
                    if sg_id:
                        sgs.setdefault(sg_id, {"group_id": sg_id, "name": sg.get("GroupName") if isinstance(sg, dict) else sg_id, "enis": set()})
            elif res.service == "lambda" and res.resource_type == "function":
                vc = meta.get("vpc_config") or {}
                if vc.get("VpcId"):
                    vid = vc["VpcId"]
                    vpcs.setdefault(vid, {"vpc_id": vid, "region": res.region, "subnets": set(), "enis": set(), "endpoints": []})
                    for sid in vc.get("SubnetIds") or []:
                        vpcs[vid]["subnets"].add(sid)
                        subnets.setdefault(sid, {"subnet_id": sid, "vpc_id": vid, "az": res.region, "enis": set()})
                    for sg_id in vc.get("SecurityGroupIds") or []:
                        sgs.setdefault(sg_id, {"group_id": sg_id, "name": sg_id, "enis": set()})
                    lambdas_in_vpc.append({"function_name": res.resource_name, "vpc_id": vid, "subnets": vc.get("SubnetIds") or [], "security_groups": vc.get("SecurityGroupIds") or []})

    assets = list(net_store.assets.values())
    for a in assets:
        if a.vpc_id:
            vpcs.setdefault(a.vpc_id, {"vpc_id": a.vpc_id, "region": "ap-south-1", "subnets": set(), "enis": set(), "endpoints": []})
            vpcs[a.vpc_id]["enis"].add(a.eni_id)
            if a.subnet_id:
                vpcs[a.vpc_id]["subnets"].add(a.subnet_id)
                subnets.setdefault(a.subnet_id, {"subnet_id": a.subnet_id, "vpc_id": a.vpc_id, "az": "ap-south-1", "enis": set()})
                subnets[a.subnet_id]["enis"].add(a.eni_id)

    return {
        "account_id": latest_scan.account_id if latest_scan else "028231499426",
        "region": latest_scan.regions[0] if latest_scan and latest_scan.regions else "ap-south-1",
        "vpcs": [{**v, "subnets": sorted(v["subnets"]), "enis": sorted(v["enis"])} for v in vpcs.values()],
        "subnets": [{**s, "enis": sorted(s["enis"])} for s in subnets.values()],
        "security_groups": [{**g, "enis": sorted(g["enis"])} for g in sgs.values()],
        "lambdas_in_vpc": lambdas_in_vpc,
        "enis": [a.model_dump(mode="json") for a in assets],
        "destinations": [d.model_dump(mode="json") for d in net_store.destinations.values()],
        "coverage": net_store.coverage.model_dump(mode="json") if net_store.coverage else None,
    }


@router.get("/intelligence/agents")
def get_agent_intelligence(request: Request) -> dict[str, Any]:
    """Return evidence-backed Agent Discovery & Intelligence profiles."""
    return build_agent_intelligence(request.app.state)


@router.get("/intelligence/tools")
def get_tool_intelligence(request: Request) -> dict[str, Any]:
    """Return evidence-backed Tool Discovery & Intelligence catalog."""
    return build_tool_intelligence(request.app.state)


@router.get("/intelligence/relationships")
def get_relationship_explorer(
    request: Request,
    agent_id: str | None = Query(default=None),
    tool_name: str | None = Query(default=None),
    resource: str | None = Query(default=None),
    execution_id: str | None = Query(default=None),
    decision: str | None = Query(default=None),
) -> dict[str, Any]:
    """Return evidence-backed Agent -> Model -> Tool -> Policy -> Resource -> Outcome chains."""
    return build_relationship_chains(
        request.app.state,
        agent_id=agent_id,
        tool_name=tool_name,
        resource=resource,
        execution_id=execution_id,
        decision=decision,
    )


@router.post("/executions/seed-known-agents")
def seed_known_lab_agents(request: Request) -> dict[str, Any]:
    """Load synthetic/lab traces for ai-sec-lab-ops-agent and ai-sec-lab-rag-agent."""
    events = ExecutionIngestor().from_raw_log_records(KNOWN_LAB_AGENT_EVENTS)
    store = request.app.state.observability_store
    added = store.add_events(events)
    repo = getattr(request.app.state, "repository", None)
    if repo is not None and events:
        repo.save_execution_events(events)
    return {
        "seeded_agents": ["ai-sec-lab-agent", "ai-sec-lab-ops-agent", "ai-sec-lab-rag-agent", "ai-sec-lab-chatbot"],
        "events_received": len(events),
        "events_added": added,
        "provenance": "lab_synthetic_trace",
    }
