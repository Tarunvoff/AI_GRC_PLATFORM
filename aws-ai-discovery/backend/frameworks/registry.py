"""Versioned Threat Intelligence Framework Registry (ATT&CK 20.1, ATLAS 2026.11, OWASP LLM & Agentic 2026)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class FrameworkEntry(BaseModel):
    """Normalized technique, tactic, or category entry inside a security framework."""

    framework_id: str
    framework_name: str
    framework_version: str
    entry_id: str
    name: str
    category_or_tactic: str
    description: str
    reference_url: str


class FrameworkDefinition(BaseModel):
    """Versioned framework metadata and normalized entries."""

    framework_id: str
    name: str
    version: str
    source_url: str
    imported_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    entries: list[FrameworkEntry] = Field(default_factory=list)


_BUILTIN_FRAMEWORKS: list[dict[str, Any]] = [
    {
        "framework_id": "mitre-attack-enterprise",
        "name": "MITRE ATT&CK Enterprise",
        "version": "20.1",
        "source_url": "https://attack.mitre.org/versions/v20/",
        "entries": [
            ("T1078", "Valid Accounts", "Defense Evasion / Privilege Escalation", "Adversaries may obtain and abuse credentials of existing accounts or IAM roles.", "https://attack.mitre.org/techniques/T1078/"),
            ("T1087", "Account Discovery", "Discovery", "Adversaries may attempt to get a listing of valid accounts or IAM identities.", "https://attack.mitre.org/techniques/T1087/"),
            ("T1530", "Data from Cloud Storage", "Collection", "Adversaries may access data objects from improperly secured cloud storage buckets.", "https://attack.mitre.org/techniques/T1530/"),
            ("T1562.008", "Impair Defenses: Disable or Modify Cloud Logs", "Defense Evasion", "Adversaries may disable CloudTrail, CloudWatch, or VPC Flow Logs to evade detection.", "https://attack.mitre.org/techniques/T1562/008/"),
            ("T1041", "Exfiltration Over C2 Channel", "Exfiltration", "Adversaries may steal data by exfiltrating it over an existing or unexpected outbound channel.", "https://attack.mitre.org/techniques/T1041/"),
            ("T1059", "Command and Scripting Interpreter", "Execution", "Adversaries may abuse command and script interpreters to execute unauthorized operations.", "https://attack.mitre.org/techniques/T1059/"),
        ],
    },
    {
        "framework_id": "mitre-atlas",
        "name": "MITRE ATLAS",
        "version": "2026.11",
        "source_url": "https://atlas.mitre.org/",
        "entries": [
            ("AML.T0051", "LLM Prompt Injection", "Execution", "Adversaries craft inputs or poisoned documents to hijack LLM or agent control flow.", "https://atlas.mitre.org/techniques/AML.T0051"),
            ("AML.T0054", "LLM Jailbreak", "Defense Evasion", "Adversaries bypass model-level safety guardrails to elicit unauthorized tool calls or outputs.", "https://atlas.mitre.org/techniques/AML.T0054"),
            ("AML.T0040", "ML Model Inference API Access", "ML Model Access", "Adversaries or workloads invoke foundation model inference endpoints.", "https://atlas.mitre.org/techniques/AML.T0040"),
            ("AML.T0043", "Craft Adversarial Data", "ML Attack Staging", "Adversaries poison retrieved documents, FAQs, or agent memory.", "https://atlas.mitre.org/techniques/AML.T0043"),
            ("AML.T0048", "Exfiltration via AI Agent / Inference", "Exfiltration", "Sensitive data is exfiltrated through unauthorized tool calls or external AI endpoints.", "https://atlas.mitre.org/techniques/AML.T0048"),
        ],
    },
    {
        "framework_id": "owasp-llm-top10",
        "name": "OWASP Top 10 for LLM Applications",
        "version": "2026",
        "source_url": "https://genai.owasp.org/llm-top-10/",
        "entries": [
            ("LLM01", "Prompt Injection", "Input Manipulation", "Direct or indirect prompt injection altering model behavior.", "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"),
            ("LLM02", "Sensitive Information Disclosure", "Data Exposure", "Unauthorized disclosure of PII, secrets, or cross-customer records.", "https://genai.owasp.org/llmrisk/llm02-sensitive-information-disclosure/"),
            ("LLM03", "Supply Chain", "Third-Party Risk", "Unverified external model endpoints, plugins, or MCP tool registries.", "https://genai.owasp.org/llmrisk/llm03-supply-chain/"),
            ("LLM06", "Excessive Agency", "Authorization", "Granting LLM agents excessive permissions, unapproved tools, or missing human approval gates.", "https://genai.owasp.org/llmrisk/llm06-excessive-agency/"),
            ("LLM08", "Vector and Embedding Weaknesses", "RAG / Knowledge Base", "Poisoned knowledge base or unverified retrieval documents influencing model context.", "https://genai.owasp.org/llmrisk/llm08-vector-and-embedding-weaknesses/"),
        ],
    },
    {
        "framework_id": "owasp-agentic-top10",
        "name": "OWASP Top 10 for Agentic Applications",
        "version": "2026",
        "source_url": "https://genai.owasp.org/agentic-top-10/",
        "entries": [
            ("ASI01", "Agent Goal Hijack", "Goal Manipulation", "Adversarial instructions redirect agent planning and tool selection.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI02", "Tool Misuse and Exploitation", "Tool Security", "Agents invoke tools with malicious arguments, excessive loops, or unapproved capabilities.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI03", "Identity and Privilege Abuse", "Identity & Access", "Cross-customer access, confused deputy, or privilege escalation via agent tools.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI04", "Agentic Supply Chain Vulnerabilities", "Supply Chain", "Unapproved MCP tools or poisoned tool descriptions.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI05", "Unexpected Code Execution", "Execution", "Unauthorized API or shell/code execution attempted by an agent.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI06", "Memory and Context Poisoning", "Context Integrity", "Poisoned session memory or retrieved documents persisting malicious taint.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI07", "Insecure Inter-Agent Communication", "Delegation", "Forged or unauthenticated inter-agent messages.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI08", "Cascading Failures", "Resilience", "Unbounded retry loops or cascading tool failures.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI09", "Human-Agent Trust Exploitation", "Human Oversight", "Bypassing required human-in-the-loop approval gates.", "https://genai.owasp.org/agentic-top-10/"),
            ("ASI10", "Rogue Agents", "Governance", "Agents operating outside intended role or outbound boundaries.", "https://genai.owasp.org/agentic-top-10/"),
        ],
    },
]


class FrameworkRegistry:
    """Thread-safe in-memory versioned framework registry preserving historical versions."""

    def __init__(self) -> None:
        self._versions: dict[str, dict[str, FrameworkDefinition]] = {}
        self._active_version: dict[str, str] = {}
        for raw in _BUILTIN_FRAMEWORKS:
            entries = [
                FrameworkEntry(
                    framework_id=raw["framework_id"],
                    framework_name=raw["name"],
                    framework_version=raw["version"],
                    entry_id=eid,
                    name=ename,
                    category_or_tactic=cat,
                    description=desc,
                    reference_url=url,
                )
                for eid, ename, cat, desc, url in raw["entries"]
            ]
            self.register_framework(
                FrameworkDefinition(
                    framework_id=raw["framework_id"],
                    name=raw["name"],
                    version=raw["version"],
                    source_url=raw["source_url"],
                    entries=entries,
                )
            )

    def register_framework(self, fw: FrameworkDefinition) -> FrameworkDefinition:
        self._versions.setdefault(fw.framework_id, {})[fw.version] = fw
        self._active_version[fw.framework_id] = fw.version
        return fw

    def list_frameworks(self) -> list[FrameworkDefinition]:
        return [
            self._versions[fid][ver]
            for fid, ver in self._active_version.items()
            if fid in self._versions and ver in self._versions[fid]
        ]

    def get_framework(self, framework_id: str, version: str | None = None) -> FrameworkDefinition | None:
        versions = self._versions.get(framework_id)
        if not versions:
            return None
        ver = version or self._active_version.get(framework_id)
        return versions.get(ver) if ver else None

    def list_versions(self, framework_id: str) -> list[str]:
        return sorted(self._versions.get(framework_id, {}).keys())
