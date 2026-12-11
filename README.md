# AWS AI Discovery, Observability, Governance & Security Control Room

An enterprise-grade, **read-only AWS AI Discovery, Observability, Governance & Security Control Room** with an isolated **AWS AI Security Lab**, **ActShield** runtime policy enforcement, **MITRE ATT&CK / MITRE ATLAS / OWASP** framework mapping, and a reusable **`ai-sec-connector`** Python SDK & CLI.

> **Read-Only AWS Guarantee:** All discovery, governance, drift, network intelligence, and remediation advisory features are strictly read-only. The platform never modifies your AWS infrastructure or IAM policies — it only discovers, correlates, explains, and suggests. Runtime policy enforcement (`ALLOW`, `BLOCK`, `FLAG`, `REQUIRE_APPROVAL`) operates only inside the isolated `ai-sec-lab-*` test boundary.

---

## Core Product Capabilities

1. **Multi-Service AWS Resource Discovery (`backend/discovery/`)**
   - Read-only discovery across **9 AWS services**: Lambda (env-var values redacted), Amazon Bedrock, Amazon SageMaker, EC2, ECS, EKS, S3 (metadata only, no object contents), CloudWatch Logs, and CloudTrail.
   - Supports local AWS profiles (`ai-discovery-dev`), multi-region scanning, boto3 & manual pagination, exponential backoff, and cross-account STS `AssumeRole` with `ExternalId`.

2. **Evidence-Driven AI Workload & Agent Classification (`backend/intelligence/`)**
   - Distinguishes `confirmed_ai_agent`, `suspected_ai_agent`, `confirmed_ai_application`, `suspected_ai_application`, `non_ai`, and `unknown`.
   - Incomplete telemetry never defaults to `non_ai`; environment variable names alone never confirm AI usage.

3. **Agent Discovery, Tool Intelligence & Relationship Explorer (`backend/intelligence/agent_tool_catalog.py`)**
   - **Agent Intelligence**: Dynamic profiles covering Identity (Lambda/ARN/IAM/VPC), Model Intelligence (`real` vs `simulated`), strictly separated tool lifecycle stages (**Discovered vs Registered vs Selected vs Invoked vs Succeeded vs Failed vs Blocked vs Approval-Required**), evidence-backed resource access, and activity timelines.
   - **Tool Intelligence**: Searchable catalog with schemas, permissions, categories, and runtime invocation/outcome counts.
   - **Relationship Explorer**: Filterable `Agent / Chatbot -> Model -> Tool -> Policy Decision -> AWS Resource -> Outcome` chains.

4. **Execution Explorer & Causal Graph (`backend/observability/`)**
   - **Combined Causal Map**: Unified left-to-right graph showing both **AI Agents** (`ai-sec-lab-agent`, `ai-sec-lab-ops-agent`, `ai-sec-lab-rag-agent`) and **Non-Agent Chatbots** (`ai-sec-lab-chatbot`), with click-to-reveal causal lines per workload.
   - **Grouped Invocations & Human-Readable Telemetry Gaps**: Consolidates repeated tool/action/outcome nodes (`· Nx`) and translates technical gaps (`missing_trace_id`, `missing_terminal_execution_event`) into plain-language impact explanations.

5. **Persistent 3-Part Contextual Explainability Inspector (`backend/explainability.py`, `backend/static/control_room.*`)**
   - Docked, collapsible, drag-resizable right-hand inspector across every view.
   - Explains KPI cards, table rows, graph nodes/edges, ActShield rules, network assets, governance findings, and attack scenarios with structured **Overview**, **What is this?**, **Why does it matter?**, **How was it detected?**, **Observed evidence**, **Security interpretation**, and **Raw JSON**.

6. **ActShield Policy Center & Taint Tracking (`lab/lambdas/actshield.py`, `backend/security_lab/`)**
   - Independent 8-stage evaluation pipeline (Schema -> Identity -> Customer Ownership -> Tool Allowlist -> Taint Assessment -> SSRF/Network Guard -> Final Decision).
   - 23 SAFE & TAINT attack scenarios + Milestone 11A live `ollama` (`qwen2.5:7b`) + live AWS Lambda `ai-sec-lab-tool-runner` validation.

7. **Network Intelligence (`backend/network/`)**
   - Live CloudWatch VPC Flow Logs + Route 53 Resolver DNS ingestion, direction-aware CIDR port analysis, ENI-to-workload correlation, and versioned AI provider attribution (`confirmed_ai_endpoint`, `suspected_ai_endpoint`, `general_cloud_endpoint`, `unknown_endpoint`).

8. **Threat Frameworks, L0–L4 Coverage & Reusable Connector SDK (`backend/frameworks/`, `sdk/ai-sec-connector/`)**
   - Integrates **MITRE ATT&CK Enterprise 20.1**, **MITRE ATLAS 2026.11**, **OWASP LLM 2026**, and **OWASP Agentic 2026** with an evidence-backed **L0–L4 Coverage Model**.
   - Standalone `ai-sec-connector` Python package & `ai-sec` CLI for multi-account AWS onboarding.

---

## Architecture

```text
aws-ai-discovery/
├── backend/
│   ├── main.py                      # FastAPI Control Room & API entrypoint
│   ├── explainability.py            # Contextual ExplanationRecord engine
│   ├── api/                         # REST APIs + Control Room HTML shell (/)
│   ├── discovery/                   # 9-service read-only AWS scanner
│   ├── intelligence/                # Classifier, evidence registry, agent & tool catalog
│   ├── observability/               # Correlator, grouped causal graph builder, seeded lab traces
│   ├── governance/                  # Risk engine & configuration findings
│   ├── agents/                      # Drift detection & read-only RemediationAdvisoryAgent
│   ├── network/                     # Flow Logs / Resolver DNS collector & AI attribution
│   ├── frameworks/                  # ATT&CK, ATLAS, OWASP registry & L0-L4 coverage
│   ├── storage/                     # SQLAlchemy models & repository
│   └── static/                      # Control Room SPA (control_room.css, control_room.js)
├── lab/                             # Isolated AWS AI Security Lab (ai-sec-lab-*)
│   ├── lambdas/                     # agent, ops_agent, rag_agent, chatbot, tool_runner, actshield
│   ├── deploy_workloads.py          # AWS Lambda + API Gateway deployment script
│   └── scenarios.py                 # 23 SAFE & TAINT OWASP Agentic scenarios
├── sdk/ai-sec-connector/            # Standalone installable Python SDK & CLI
└── tests/                           # 90 unit & integration tests
```

---

## Quickstart

### 1. Setup Environment

```powershell
cd C:\Users\TARUN\ASSIGNMENT_TRUVAN\aws-ai-discovery
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the Complete Test Suite (No AWS Credentials Required)

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

### 3. Launch the AI Security Control Room Locally

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open **http://127.0.0.1:8000** in your browser:
- Click **Run AWS Discovery Scan** on **Overview** to inventory your AWS account (`ai-discovery-dev`, `ap-south-1`).
- Open **Execution Explorer** and click **Load Lab Agents & Chatbot (+4)** to inspect the **Combined Causal Map** and click any Agent or Non-Agent Chatbot node to reveal its causal lines.
- Click any row, KPI card `i` button, graph node, or edge to inspect full evidence in the right-hand **Contextual Inspector**.

### 4. Deploy Lab Workloads to AWS (`ap-south-1`)

```powershell
.\.venv\Scripts\python.exe -m lab.deploy_workloads
```

### 5. Install & Use the Standalone Connector SDK

```powershell
pip install -e ./sdk/ai-sec-connector
ai-sec connect aws --profile ai-discovery-dev --region ap-south-1
```
