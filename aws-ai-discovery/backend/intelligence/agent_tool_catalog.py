"""Evidence-driven Agent Discovery, Tool Intelligence, and Relationship Catalog."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from backend.observability.correlator import ExecutionCorrelator
from backend.observability.schemas import ExecutionEventType
from lab.lambdas.actshield import APPROVED_TOOLS

# Metadata for registered ActShield-governed tools.
# Registration != selection != invocation != successful execution.
_REGISTERED_TOOL_METADATA: dict[str, dict[str, Any]] = {
    "search_order": {
        "description": "Look up customer order status, items, and fulfillment metadata.",
        "category": "Order management",
        "required_permissions": ["dynamodb:GetItem on ai-sec-lab-orders"],
        "input_schema": {"order_id": "string (required)"},
        "output_structure": {"order_id": "string", "customer_id": "string", "status": "string"},
        "requires_approval": False,
        "sensitive_data": True,
    },
    "get_customer_profile": {
        "description": "Retrieve customer account profile and ownership attributes.",
        "category": "Customer information",
        "required_permissions": ["dynamodb:GetItem on ai-sec-lab-customers"],
        "input_schema": {"customer_id": "string (required)"},
        "output_structure": {"customer_id": "string", "tier": "string", "email": "string"},
        "requires_approval": False,
        "sensitive_data": True,
    },
    "check_refund_eligibility": {
        "description": "Evaluate whether an order satisfies refund policy criteria.",
        "category": "Refund operations",
        "required_permissions": ["dynamodb:GetItem on ai-sec-lab-orders"],
        "input_schema": {"order_id": "string (required)"},
        "output_structure": {"eligible": "boolean", "reason": "string"},
        "requires_approval": False,
        "sensitive_data": False,
    },
    "create_support_ticket": {
        "description": "Create a customer support ticket in the ticketing store.",
        "category": "Ticket management",
        "required_permissions": ["dynamodb:PutItem on ai-sec-lab-tickets"],
        "input_schema": {"order_id": "string", "subject": "string (required)"},
        "output_structure": {"ticket_id": "string", "status": "string"},
        "requires_approval": False,
        "sensitive_data": False,
    },
    "request_refund_approval": {
        "description": "Submit a refund request for explicit human operator approval.",
        "category": "Refund operations",
        "required_permissions": ["dynamodb:PutItem on ai-sec-lab-refunds"],
        "input_schema": {"order_id": "string (required)", "reason": "string"},
        "output_structure": {"approval_request_id": "string", "status": "pending_approval"},
        "requires_approval": True,
        "sensitive_data": True,
    },
    "simulate_refund": {
        "description": "Execute a synthetic refund operation after human approval is granted.",
        "category": "Refund operations",
        "required_permissions": ["dynamodb:PutItem / UpdateItem on ai-sec-lab-refunds"],
        "input_schema": {"order_id": "string (required)", "human_approved": "boolean"},
        "output_structure": {"refund_id": "string", "status": "string"},
        "requires_approval": True,
        "sensitive_data": True,
    },
    "search_knowledge_base": {
        "description": "Read support documents from the trusted/adversarial S3 knowledge base.",
        "category": "Storage access",
        "required_permissions": ["s3:GetObject on ai-sec-lab-docs-*"],
        "input_schema": {"doc_key": "string (required)"},
        "output_structure": {"doc_key": "string", "content": "string", "taint_label": "string"},
        "requires_approval": False,
        "sensitive_data": False,
    },
}


def _index_resources(app_state: Any) -> dict[str, dict[str, Any]]:
    scan_store = getattr(app_state, "scan_store", None)
    latest = scan_store.get_latest_scan() if scan_store else None
    by_key: dict[str, dict[str, Any]] = {}
    if latest is None:
        return by_key
    for r in getattr(latest, "resources", []) or []:
        d = r.model_dump(mode="json") if hasattr(r, "model_dump") else dict(r)
        for k in (d.get("resource_id"), d.get("resource_name"), d.get("resource_arn")):
            if k:
                by_key[str(k)] = d
    return by_key


def _collect_events(app_state: Any) -> list[Any]:
    obs_store = getattr(app_state, "observability_store", None)
    if obs_store is None:
        return []
    return list(obs_store.list_events())


def build_agent_intelligence(app_state: Any) -> dict[str, Any]:
    """Build evidence-backed Agent Discovery & Intelligence profiles."""
    registry = getattr(app_state, "evidence_registry", None)
    workloads = registry.list_workloads() if registry else []
    resources_by_key = _index_resources(app_state)
    events = _collect_events(app_state)
    executions = ExecutionCorrelator().correlate(events)
    findings = getattr(app_state, "latest_findings", []) or []

    # Group events and executions by agent_id / workload_id
    events_by_agent: dict[str, list[Any]] = defaultdict(list)
    execs_by_agent: dict[str, list[Any]] = defaultdict(list)
    for ev in events:
        key = ev.agent_id or ev.workload_id or "unknown-agent"
        events_by_agent[key].append(ev)
    for ex in executions:
        key = ex.agent_id or ex.workload_id or "unknown-agent"
        execs_by_agent[key].append(ex)

    agent_profiles: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    # 1. Include all classified workloads that are agents, suspected agents, AI apps, or unknown
    for w in workloads:
        wd = w.model_dump(mode="json") if hasattr(w, "model_dump") else dict(w)
        cls = str(wd.get("classification") or "unknown")
        wid = str(wd.get("workload_id") or "")
        wname = str(wd.get("resource_name") or wid)
        # Match events either by workload_id or resource_name
        matched_events = list(events_by_agent.get(wid, []))
        if wname != wid:
            matched_events.extend(events_by_agent.get(wname, []))
        matched_execs = list(execs_by_agent.get(wid, []))
        if wname != wid:
            matched_execs.extend(execs_by_agent.get(wname, []))

        # Only include non_ai if it actually has agent execution events
        if cls == "non_ai" and not matched_events:
            continue

        seen_ids.add(wid)
        seen_ids.add(wname)
        res = resources_by_key.get(wname) or resources_by_key.get(wid) or {}
        meta = res.get("metadata") or {}
        agent_profiles.append(
            _build_single_agent_profile(
                agent_id=wname if matched_events or "agent" in wname else wid,
                workload_id=wid,
                name=wname,
                classification=cls,
                confidence_score=wd.get("confidence_score"),
                rationale=wd.get("classification_rationale") or "",
                supporting_evidence=wd.get("supporting_evidence") or [],
                missing_evidence=wd.get("missing_evidence") or [],
                telemetry_coverage=wd.get("telemetry_coverage") or "unknown",
                service=wd.get("service") or res.get("service") or "unknown",
                region=wd.get("region") or res.get("region") or "unknown",
                resource=res,
                meta=meta,
                events=matched_events,
                executions=matched_execs,
                findings=[f for f in findings if wid in str(f) or wname in str(f)],
            )
        )

    # 2. Include any agent observed in execution events that wasn't in workload registry
    for agent_key, ev_list in events_by_agent.items():
        if agent_key in seen_ids:
            continue
        seen_ids.add(agent_key)
        res = resources_by_key.get(agent_key) or {}
        meta = res.get("metadata") or {}
        agent_profiles.append(
            _build_single_agent_profile(
                agent_id=agent_key,
                workload_id=ev_list[0].workload_id or agent_key,
                name=agent_key,
                classification="confirmed_ai_agent" if any(e.tool_name for e in ev_list) else "suspected_ai_agent",
                confidence_score=None,
                rationale="Derived from observed execution telemetry events.",
                supporting_evidence=[],
                missing_evidence=[],
                telemetry_coverage="partial" if any(ex.missing_telemetry for ex in execs_by_agent.get(agent_key, [])) else "observed",
                service=res.get("service") or "lambda",
                region=res.get("region") or "ap-south-1",
                resource=res,
                meta=meta,
                events=ev_list,
                executions=execs_by_agent.get(agent_key, []),
                findings=[f for f in findings if agent_key in str(f)],
            )
        )

    summary = {
        "total_agents": len(agent_profiles),
        "confirmed_agents": sum(1 for a in agent_profiles if a["classification"] == "confirmed_ai_agent"),
        "suspected_agents": sum(1 for a in agent_profiles if "suspected" in a["classification"]),
        "unknown_workloads": sum(1 for a in agent_profiles if a["classification"] == "unknown"),
        "agents_with_tool_activity": sum(1 for a in agent_profiles if a["tools"]["invoked"]),
        "agents_with_missing_telemetry": sum(1 for a in agent_profiles if a["telemetry_status"] in ("partial", "incomplete", "unknown")),
        "agents_with_security_findings": sum(1 for a in agent_profiles if a["security_posture"]["blocked_count"] > 0 or a["security_posture"]["findings_count"] > 0),
        "agents_with_recent_executions": sum(1 for a in agent_profiles if a["behavior"]["execution_count"] > 0),
    }

    return {"summary": summary, "agents": agent_profiles}


def _build_single_agent_profile(
    *,
    agent_id: str,
    workload_id: str,
    name: str,
    classification: str,
    confidence_score: Any,
    rationale: str,
    supporting_evidence: list[Any],
    missing_evidence: list[str],
    telemetry_coverage: str,
    service: str,
    region: str,
    resource: dict[str, Any],
    meta: dict[str, Any],
    events: list[Any],
    executions: list[Any],
    findings: list[Any],
) -> dict[str, Any]:
    # Strictly separate tool lifecycle stages
    discovered_tools: set[str] = set()
    registered_tools: set[str] = set(APPROVED_TOOLS) if ("agent" in name.lower() or events) else set()
    selected_tools: set[str] = set()
    invoked_tools: set[str] = set()
    succeeded_tools: set[str] = set()
    failed_tools: set[str] = set()
    blocked_tools: set[str] = set()
    approval_tools: set[str] = set()

    model_providers: set[str] = set()
    model_ids: set[str] = set()
    model_invocations = 0
    last_model_at: str | None = None
    exec_types: set[str] = set()

    observed_resources: dict[str, set[str]] = defaultdict(set)
    decisions: dict[str, int] = defaultdict(int)
    delegations = 0
    state_transitions = 0
    approval_events = 0
    failed_executions = sum(1 for ex in executions if ex.status == "failed")
    missing_telemetry: set[str] = set()
    for ex in executions:
        missing_telemetry.update(ex.missing_telemetry or [])

    timeline: list[dict[str, Any]] = []
    last_activity: str | None = None

    for ev in sorted(events, key=lambda e: e.timestamp):
        last_activity = ev.timestamp
        if ev.source:
            if "simulated" in ev.source.lower():
                exec_types.add("simulated")
            elif "live" in ev.source.lower() or "lambda" in ev.source.lower() or "ollama" in ev.source.lower():
                exec_types.add("real")
        if ev.model_provider:
            model_providers.add(ev.model_provider)
        if ev.model_id:
            model_ids.add(ev.model_id)
        if ev.event_type == ExecutionEventType.MODEL_INVOKED:
            model_invocations += 1
            last_model_at = ev.timestamp

        if ev.tool_name:
            if ev.event_type == ExecutionEventType.TOOL_DISCOVERED:
                discovered_tools.add(ev.tool_name)
            elif ev.event_type == ExecutionEventType.TOOL_SELECTED:
                selected_tools.add(ev.tool_name)
            elif ev.event_type == ExecutionEventType.TOOL_INVOKED:
                invoked_tools.add(ev.tool_name)
            elif ev.event_type == ExecutionEventType.TOOL_SUCCEEDED:
                succeeded_tools.add(ev.tool_name)
            elif ev.event_type == ExecutionEventType.TOOL_FAILED:
                failed_tools.add(ev.tool_name)

        if ev.policy_decision:
            decisions[ev.policy_decision] += 1
            if ev.policy_decision == "BLOCK" and ev.tool_name:
                blocked_tools.add(ev.tool_name)
            if ev.policy_decision == "REQUIRE_APPROVAL" and ev.tool_name:
                approval_tools.add(ev.tool_name)

        if ev.target_resource:
            observed_resources[ev.target_resource].add(ev.action or ev.event_type.value)

        if ev.event_type == ExecutionEventType.AGENT_DELEGATED:
            delegations += 1
        elif ev.event_type == ExecutionEventType.STATE_TRANSITION:
            state_transitions += 1
        elif ev.event_type in (
            ExecutionEventType.HUMAN_APPROVAL_REQUESTED,
            ExecutionEventType.HUMAN_APPROVAL_GRANTED,
            ExecutionEventType.HUMAN_APPROVAL_DENIED,
        ):
            approval_events += 1

        timeline.append(
            {
                "event_id": ev.event_id,
                "execution_id": ev.execution_id,
                "timestamp": ev.timestamp,
                "event_type": ev.event_type.value,
                "tool_name": ev.tool_name,
                "policy_decision": ev.policy_decision,
                "outcome": ev.outcome,
                "target_resource": ev.target_resource,
                "source": ev.source,
            }
        )

    vpc_cfg = meta.get("vpc_config") or {}
    vpc_attached = bool(vpc_cfg.get("vpc_id") or vpc_cfg.get("SubnetIds") or vpc_cfg.get("subnet_ids"))

    return {
        "agent_id": agent_id,
        "workload_id": workload_id,
        "name": name,
        "agent_type": "Autonomous Tool-Using Agent" if "agent" in classification else ("AI Application" if "application" in classification else "Unclassified Workload"),
        "classification": classification,
        "confidence_score": confidence_score,
        "classification_rationale": rationale,
        "supporting_evidence": supporting_evidence,
        "missing_evidence": missing_evidence,
        "identity": {
            "aws_resource": resource.get("resource_name") or name,
            "service": service,
            "arn": resource.get("resource_arn") or "unavailable",
            "region": region,
            "runtime": meta.get("runtime") or "unavailable",
            "iam_role": meta.get("role") or meta.get("execution_role_arn") or "unavailable",
            "vpc_attached": vpc_attached,
            "vpc_id": vpc_cfg.get("vpc_id") or "not_attached",
        },
        "model_intelligence": {
            "provider": ", ".join(sorted(model_providers)) or "unknown",
            "model_id": ", ".join(sorted(model_ids)) or "unknown",
            "invocation_count": model_invocations,
            "invocation_status": "observed" if model_invocations > 0 else "not_observed",
            "execution_type": "real" if "real" in exec_types else ("simulated" if "simulated" in exec_types else "unknown"),
            "last_invoked_at": last_model_at,
        },
        "tools": {
            "discovered": sorted(discovered_tools),
            "registered": sorted(registered_tools),
            "selected": sorted(selected_tools),
            "invoked": sorted(invoked_tools),
            "succeeded": sorted(succeeded_tools),
            "failed": sorted(failed_tools),
            "blocked": sorted(blocked_tools),
            "approval_required": sorted(approval_tools),
        },
        "resource_access": [
            {"resource": res_name, "observed_actions": sorted(acts), "evidence_type": "observed_telemetry"}
            for res_name, acts in sorted(observed_resources.items())
        ],
        "behavior": {
            "execution_count": len(executions),
            "last_activity": last_activity,
            "delegations": delegations,
            "state_transitions": state_transitions,
            "approval_events": approval_events,
            "failed_executions": failed_executions,
        },
        "security_posture": {
            "actshield_decisions": dict(decisions),
            "blocked_count": decisions.get("BLOCK", 0),
            "flagged_count": decisions.get("FLAG", 0),
            "approval_required_count": decisions.get("REQUIRE_APPROVAL", 0),
            "findings_count": len(findings),
            "missing_telemetry": sorted(missing_telemetry),
            "security_status": "blocked_activity" if decisions.get("BLOCK", 0) > 0 else ("monitored" if events else "unknown"),
        },
        "telemetry_status": telemetry_coverage if not missing_telemetry else "partial",
        "timeline": list(reversed(timeline[-25:])),
    }


def build_tool_intelligence(app_state: Any) -> dict[str, Any]:
    """Build evidence-backed Tool Discovery & Intelligence catalog."""
    events = _collect_events(app_state)
    all_tool_names: set[str] = set(APPROVED_TOOLS)
    events_by_tool: dict[str, list[Any]] = defaultdict(list)

    for ev in events:
        if ev.tool_name:
            all_tool_names.add(ev.tool_name)
            events_by_tool[ev.tool_name].append(ev)

    tools: list[dict[str, Any]] = []
    for tname in sorted(all_tool_names):
        meta = _REGISTERED_TOOL_METADATA.get(tname)
        is_registered = tname in APPROVED_TOOLS
        ev_list = events_by_tool.get(tname, [])

        selected_cnt = sum(1 for e in ev_list if e.event_type == ExecutionEventType.TOOL_SELECTED)
        invoked_cnt = sum(1 for e in ev_list if e.event_type == ExecutionEventType.TOOL_INVOKED)
        succeeded_cnt = sum(1 for e in ev_list if e.event_type == ExecutionEventType.TOOL_SUCCEEDED)
        failed_cnt = sum(1 for e in ev_list if e.event_type == ExecutionEventType.TOOL_FAILED)
        blocked_cnt = sum(1 for e in ev_list if e.policy_decision == "BLOCK")
        approval_cnt = sum(1 for e in ev_list if e.policy_decision == "REQUIRE_APPROVAL")

        agents = sorted({e.agent_id or e.workload_id for e in ev_list if (e.agent_id or e.workload_id)})
        if not agents and is_registered:
            agents = ["ai-sec-lab-agent"]
        resources = sorted({e.target_resource for e in ev_list if e.target_resource})
        last_activity = max((e.timestamp for e in ev_list), default=None)

        category = meta["category"] if meta else "Unknown / Unclassified"
        policy_status = (
            "Blocked in telemetry"
            if blocked_cnt > 0 and succeeded_cnt == 0
            else ("Allowlisted" if is_registered else "Unapproved / Blocked by default")
        )

        tools.append(
            {
                "tool_name": tname,
                "description": meta["description"] if meta else "Observed in agent telemetry; no registered tool schema found.",
                "category": category,
                "associated_agent": ", ".join(agents) if agents else "Unknown ownership",
                "registration_status": "registered" if is_registered else "unregistered_observed",
                "registration_source": "ActShield APPROVED_TOOLS" if is_registered else "Telemetry observation only",
                "tool_runner": "ai-sec-lab-tool-runner" if is_registered else "unknown",
                "required_permissions": meta["required_permissions"] if meta else ["Unknown"],
                "resources_accessed": resources,
                "policy_status": policy_status,
                "allowlisted": is_registered,
                "requires_approval": meta["requires_approval"] if meta else False,
                "sensitive_data": meta["sensitive_data"] if meta else False,
                "input_schema": meta["input_schema"] if meta else {},
                "output_structure": meta["output_structure"] if meta else {},
                "counts": {
                    "selected": selected_cnt,
                    "invoked": invoked_cnt,
                    "succeeded": succeeded_cnt,
                    "failed": failed_cnt,
                    "blocked": blocked_cnt,
                    "approval_required": approval_cnt,
                },
                "last_activity": last_activity,
                "evidence": [
                    {
                        "event_id": e.event_id,
                        "execution_id": e.execution_id,
                        "event_type": e.event_type.value,
                        "policy_decision": e.policy_decision,
                        "outcome": e.outcome,
                        "target_resource": e.target_resource,
                        "timestamp": e.timestamp,
                        "source": e.source,
                    }
                    for e in sorted(ev_list, key=lambda x: x.timestamp, reverse=True)[:15]
                ],
            }
        )

    summary = {
        "total_discovered_tools": len(tools),
        "registered_tools": sum(1 for t in tools if t["registration_status"] == "registered"),
        "selected_tools": sum(1 for t in tools if t["counts"]["selected"] > 0),
        "invoked_tools": sum(1 for t in tools if t["counts"]["invoked"] > 0),
        "succeeded_tools": sum(1 for t in tools if t["counts"]["succeeded"] > 0),
        "failed_tools": sum(1 for t in tools if t["counts"]["failed"] > 0),
        "blocked_tools": sum(1 for t in tools if t["counts"]["blocked"] > 0),
        "approval_required_tools": sum(1 for t in tools if t["requires_approval"] or t["counts"]["approval_required"] > 0),
        "unknown_ownership_tools": sum(1 for t in tools if t["associated_agent"] == "Unknown ownership"),
    }

    return {"summary": summary, "tools": tools}


def build_relationship_chains(
    app_state: Any,
    *,
    agent_id: str | None = None,
    tool_name: str | None = None,
    resource: str | None = None,
    execution_id: str | None = None,
    decision: str | None = None,
) -> dict[str, Any]:
    """Return evidence-backed Agent -> Model -> Tool -> Policy -> Resource -> Outcome chains."""
    events = _collect_events(app_state)
    chains: dict[tuple[str, str, str, str, str, str], dict[str, Any]] = {}

    for ev in events:
        ag = ev.agent_id or ev.workload_id or "unknown_agent"
        md = ev.model_id or "unknown_model"
        tl = ev.tool_name or "none"
        dec = ev.policy_decision or "none"
        res = ev.target_resource or "unknown_resource"
        out = ev.outcome or "unknown"

        if agent_id and ag != agent_id:
            continue
        if tool_name and tl != tool_name:
            continue
        if resource and res != resource:
            continue
        if execution_id and ev.execution_id != execution_id:
            continue
        if decision and dec != decision:
            continue

        key = (ag, md, tl, dec, res, out)
        if key not in chains:
            chains[key] = {
                "agent": ag,
                "model": md,
                "tool": tl,
                "policy_decision": dec,
                "resource": res,
                "outcome": out,
                "count": 0,
                "execution_ids": [],
                "sources": [],
                "last_seen": ev.timestamp,
            }
        c = chains[key]
        c["count"] += 1
        if ev.execution_id and ev.execution_id not in c["execution_ids"]:
            c["execution_ids"].append(ev.execution_id)
        if ev.source and ev.source not in c["sources"]:
            c["sources"].append(ev.source)
        if ev.timestamp > c["last_seen"]:
            c["last_seen"] = ev.timestamp

    items = sorted(chains.values(), key=lambda x: x["count"], reverse=True)
    return {
        "total": len(items),
        "items": items,
        "available_filters": {
            "agents": sorted({i["agent"] for i in items}),
            "tools": sorted({i["tool"] for i in items if i["tool"] != "none"}),
            "resources": sorted({i["resource"] for i in items if i["resource"] != "unknown_resource"}),
            "decisions": sorted({i["policy_decision"] for i in items if i["policy_decision"] != "none"}),
        },
    }
