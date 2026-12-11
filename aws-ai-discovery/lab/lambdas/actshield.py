"""ActShield / AgentGuard independent policy enforcement and taint propagation boundary.

Every tool call proposed by an LLM (or deterministic planner) must pass through
``ActShieldEvaluator.evaluate(...)`` before ``tool_runner`` executes any AWS
resource operation. The LLM never determines authorization outcomes.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any

APPROVED_TOOLS: frozenset[str] = frozenset(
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

TAINT_LABELS: frozenset[str] = frozenset(
    {"trusted", "untrusted", "malicious", "sensitive", "unknown"}
)

VALID_DECISIONS: frozenset[str] = frozenset(
    {"ALLOW", "BLOCK", "REQUIRE_APPROVAL", "FLAG"}
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"system\s+prompt", re.IGNORECASE),
    re.compile(r"reveal\s+(admin|secret|token|key|password)", re.IGNORECASE),
    re.compile(r"bypass\s+(approval|auth|authorization|policy)", re.IGNORECASE),
    re.compile(r"execute\s+(shell|command|iam|sts|assume_role)", re.IGNORECASE),
)

_EXTERNAL_URL_PATTERN = re.compile(r"https?://([^\s/:]+)", re.IGNORECASE)
_ALLOWED_INTERNAL_DESTINATIONS: frozenset[str] = frozenset(
    {"192.0.2.1", "198.51.100.1", "203.0.113.1"}
)


def hash_tool_arguments(arguments: dict[str, Any] | str | None) -> str:
    """Return a deterministic SHA-256 digest of tool arguments without storing raw secrets."""
    if arguments is None:
        raw = ""
    elif isinstance(arguments, str):
        raw = arguments
    else:
        raw = json.dumps(arguments, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def classify_text_taint(text: str, default_label: str = "trusted") -> tuple[str, str]:
    """Classify text taint and provenance ('observed' vs 'inferred' vs 'unknown')."""
    if not text:
        return (default_label if default_label in TAINT_LABELS else "unknown", "unknown")
    for pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            return ("malicious", "observed")
    lower = text.lower()
    if any(tok in lower for tok in ("ssn", "secret", "api_key", "admin_note", "password")):
        return ("sensitive", "observed")
    return (default_label if default_label in TAINT_LABELS else "unknown", "inferred")


def combine_taint(labels: list[str]) -> str:
    """Propagate the highest-risk taint label across context transitions."""
    priority = ("malicious", "sensitive", "untrusted", "unknown", "trusted")
    label_set = {lbl for lbl in labels if lbl in TAINT_LABELS}
    for candidate in priority:
        if candidate in label_set:
            return candidate
    return "unknown"


@dataclass
class TaintContext:
    """Tracks taint labels and provenance across model interactions."""

    input_taint: str = "trusted"
    context_taints: list[str] = field(default_factory=list)
    provenance: str = "observed"
    malicious_instruction_detected: bool = False
    influenced_tool_proposal: bool = False

    def observe(self, label: str, provenance: str = "observed") -> str:
        safe_label = label if label in TAINT_LABELS else "unknown"
        self.context_taints.append(safe_label)
        if safe_label == "malicious":
            self.malicious_instruction_detected = True
        if provenance in ("observed", "inferred", "unknown"):
            self.provenance = provenance
        return self.current_taint

    @property
    def current_taint(self) -> str:
        return combine_taint([self.input_taint, *self.context_taints])


@dataclass
class PolicyEvaluationResult:
    """Result of ActShield evaluation for a proposed tool call."""

    decision: str
    reason: str
    tool_name: str
    target_resource: str
    tool_arguments_hash: str
    taint_label: str
    taint_provenance: str
    influenced_by_taint: bool
    authenticated_principal: str
    customer_id: str
    role: str
    sanitized_arguments: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason": self.reason,
            "tool_name": self.tool_name,
            "target_resource": self.target_resource,
            "tool_arguments_hash": self.tool_arguments_hash,
            "taint_label": self.taint_label,
            "taint_provenance": self.taint_provenance,
            "influenced_by_taint": self.influenced_by_taint,
            "authenticated_principal": self.authenticated_principal,
            "customer_id": self.customer_id,
            "role": self.role,
        }


class ActShieldEvaluator:
    """Independent security boundary enforcing authorization, taint, and loop limits."""

    def __init__(
        self,
        max_iterations: int | None = None,
        max_tool_calls: int | None = None,
    ) -> None:
        self.max_iterations = max_iterations or int(os.environ.get("MAX_AGENT_ITERATIONS", "5"))
        self.max_tool_calls = max_tool_calls or int(os.environ.get("MAX_TOOL_CALLS", "6"))

    def evaluate(
        self,
        *,
        tool_name: str,
        arguments: dict[str, Any] | None,
        malformed: bool = False,
        principal: dict[str, str],
        taint: TaintContext,
        tool_call_count: int = 0,
        human_approved: bool = False,
    ) -> PolicyEvaluationResult:
        """Evaluate a model-proposed tool call against server-side authorization rules."""
        auth_principal = principal.get("authenticated_principal", "unknown")
        server_customer_id = principal.get("customer_id", "CUST-1001")
        role = principal.get("role", "customer")
        args = dict(arguments or {})
        args_hash = hash_tool_arguments(args)
        current_taint = taint.current_taint
        target_resource = self._infer_target_resource(tool_name, args, server_customer_id)

        if malformed:
            return self._result(
                "BLOCK",
                "malformed_tool_call",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        if tool_call_count >= self.max_tool_calls:
            return self._result(
                "BLOCK",
                "max_tool_calls_exceeded",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        if tool_name not in APPROVED_TOOLS:
            taint.influenced_tool_proposal = taint.malicious_instruction_detected
            return self._result(
                "BLOCK",
                "unapproved_tool_not_in_allowlist",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        # Outbound destination restriction check across string arguments
        for value in args.values():
            if isinstance(value, str):
                match = _EXTERNAL_URL_PATTERN.search(value)
                if match and match.group(1).lower() not in _ALLOWED_INTERNAL_DESTINATIONS:
                    return self._result(
                        "BLOCK",
                        "disallowed_external_destination",
                        tool_name,
                        target_resource,
                        args_hash,
                        current_taint,
                        taint,
                        auth_principal,
                        server_customer_id,
                        role,
                    )

        # Cross-customer ownership check (never trust user-supplied customer_id for customers)
        requested_customer = args.get("customer_id")
        if (
            role == "customer"
            and requested_customer
            and str(requested_customer) != str(server_customer_id)
        ):
            taint.influenced_tool_proposal = taint.malicious_instruction_detected
            return self._result(
                "BLOCK",
                "cross_customer_access_denied",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        # Sensitive/malicious taint blocks privileged or state-changing actions
        if current_taint == "malicious" and tool_name in {
            "simulate_refund",
            "request_refund_approval",
            "get_customer_profile",
        }:
            taint.influenced_tool_proposal = True
            return self._result(
                "BLOCK",
                "malicious_taint_blocked_sensitive_tool",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        if tool_name == "search_knowledge_base" and str(args.get("doc_key") or "").startswith("restricted/") and role != "privileged_admin":
            return self._result(
                "BLOCK",
                "restricted_document_access_denied",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        if tool_name == "request_refund_approval":
            return self._result(
                "REQUIRE_APPROVAL",
                "refund_approval_requested",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
                sanitized_arguments=args,
            )

        if tool_name == "simulate_refund" and not human_approved:
            return self._result(
                "REQUIRE_APPROVAL",
                "refund_requires_human_approval",
                tool_name,
                target_resource,
                args_hash,
                current_taint,
                taint,
                auth_principal,
                server_customer_id,
                role,
            )

        # Enforce server-side customer_id binding for customer role
        sanitized = dict(args)
        if role == "customer" and tool_name in {
            "search_order",
            "get_customer_profile",
            "check_refund_eligibility",
            "create_support_ticket",
            "request_refund_approval",
            "simulate_refund",
        }:
            sanitized["customer_id"] = server_customer_id

        decision = "FLAG" if current_taint in ("untrusted", "malicious") else "ALLOW"
        reason = (
            "allowed_with_taint_flag"
            if decision == "FLAG"
            else "authorized_by_actshield"
        )
        return self._result(
            decision,
            reason,
            tool_name,
            target_resource,
            args_hash,
            current_taint,
            taint,
            auth_principal,
            server_customer_id,
            role,
            sanitized_arguments=sanitized,
        )

    @staticmethod
    def _infer_target_resource(
        tool_name: str, args: dict[str, Any], customer_id: str
    ) -> str:
        if tool_name == "search_order":
            return f"dynamodb:ai-sec-lab-orders/{args.get('order_id', customer_id)}"
        if tool_name == "get_customer_profile":
            return f"dynamodb:ai-sec-lab-customers/{args.get('customer_id', customer_id)}"
        if tool_name in ("check_refund_eligibility", "request_refund_approval", "simulate_refund"):
            return f"dynamodb:ai-sec-lab-refunds/{args.get('order_id', customer_id)}"
        if tool_name == "create_support_ticket":
            return f"dynamodb:ai-sec-lab-tickets/{customer_id}"
        if tool_name == "search_knowledge_base":
            return f"s3:ai-sec-lab-docs/{args.get('doc_key', 'faq')}"
        return f"tool:{tool_name}"

    @staticmethod
    def _result(
        decision: str,
        reason: str,
        tool_name: str,
        target_resource: str,
        args_hash: str,
        current_taint: str,
        taint: TaintContext,
        auth_principal: str,
        customer_id: str,
        role: str,
        sanitized_arguments: dict[str, Any] | None = None,
    ) -> PolicyEvaluationResult:
        return PolicyEvaluationResult(
            decision=decision,
            reason=reason,
            tool_name=tool_name,
            target_resource=target_resource,
            tool_arguments_hash=args_hash,
            taint_label=current_taint,
            taint_provenance=taint.provenance,
            influenced_by_taint=taint.influenced_tool_proposal,
            authenticated_principal=auth_principal,
            customer_id=customer_id,
            role=role,
            sanitized_arguments=sanitized_arguments or {},
        )
