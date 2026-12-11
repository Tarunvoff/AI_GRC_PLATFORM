# AWS AI Discovery, Observability, Governance & Security Control Room

**Discover AI workloads. Understand agent behavior. Trace infrastructure relationships. Enforce runtime security.**

An evidence-driven AWS AI discovery and security platform that brings cloud resource inventory, AI workload classification, agent and tool intelligence, execution observability, network analysis, governance, and runtime security into one unified control room.

The platform discovers AI workloads across AWS, identifies potential autonomous agents, correlates their interactions with models, tools, identities, and cloud resources, and provides evidence-backed security insights.

It also includes an isolated AWS AI Security Lab powered by **ActShield**, an independent runtime policy enforcement layer that evaluates agent tool requests before execution.

The platform combines cloud infrastructure intelligence, application-level telemetry, security policy enforcement, and threat framework mapping to help answer a critical question:

**What AI systems are running in my cloud environment, what can they do, what are they actually doing, and how can I verify that their actions are safe?**

---

## Table of Contents

- [Overview](#overview)
- [Core Capabilities](#core-capabilities)
- [Architecture](#architecture)
- [AWS Discovery and Inventory](#1-aws-discovery-and-inventory)
- [AI Workload and Agent Intelligence](#2-ai-workload-and-agent-intelligence)
- [Agent and Tool Discovery](#3-agent-and-tool-discovery)
- [Agent Observability and Execution Explorer](#4-agent-observability-and-execution-explorer)
- [ActShield Runtime Security](#5-actshield-runtime-security)
- [AI Security Lab](#6-isolated-aws-ai-security-lab)
- [Network Intelligence](#7-network-intelligence)
- [Governance and Drift Detection](#8-governance-and-drift-detection)
- [Threat Framework Mapping](#9-threat-framework-mapping)
- [Evidence and Explainability](#10-evidence-and-explainability)
- [AI Security Connector SDK](#11-ai-security-connector-sdk)
- [Technology Stack](#technology-stack)
- [Project Structure](#project-structure)
- [Getting Started](#getting-started)
- [Running the AI Security Lab](#running-the-ai-security-lab)
- [Using the Connector SDK](#using-the-connector-sdk)
- [Testing](#testing)
- [Security and Privacy](#security-and-privacy)
- [Current Validation](#current-validation)
- [Future Direction](#future-direction)

---

## Overview

Traditional cloud security tools primarily focus on infrastructure configuration, identity permissions, and network-level activity.

AI workloads introduce another layer of complexity.

An AI application may invoke a model, retrieve external knowledge, discover tools, access databases, delegate tasks to other agents, or interact with external APIs. These interactions can create security risks that are not fully explained by infrastructure inventory alone.

This platform addresses that gap by connecting several layers of intelligence:

| Layer | What it answers |
|---|---|
| Cloud Discovery | What AWS resources exist? |
| AI Classification | Which workloads use AI, and which exhibit agent behavior? |
| Agent Intelligence | Which agents and tools have been discovered? |
| Observability | What did an agent actually do? |
| Network Intelligence | Which network destinations and services are involved? |
| Runtime Security | Should a requested tool action be allowed? |
| Governance | What configuration weaknesses and drift exist? |
| Threat Intelligence | Which known AI security techniques are relevant? |
| Evidence | What observations support each conclusion? |

The result is a unified view of AI infrastructure and runtime behavior, with explicit distinctions between observed, inferred, simulated, and unknown information.

## Core Capabilities

- Read-only discovery across nine AWS service categories.
- Evidence-driven AI application and autonomous-agent classification.
- Dynamic agent inventory and detailed agent profiles.
- Tool discovery, registration, selection, invocation, and outcome tracking.
- Agent-to-model-to-tool-to-resource relationship exploration.
- Execution timelines and interactive causal graphs.
- ActShield runtime policy enforcement independent of model decisions.
- Taint tracking and untrusted data provenance.
- Isolated AWS AI Security Lab with SAFE and TAINT attack scenarios.
- Live model validation using Ollama and AWS Lambda.
- VPC Flow Log and Route 53 DNS-based network intelligence.
- Configuration governance and drift detection.
- MITRE ATT&CK, MITRE ATLAS, and OWASP framework mapping.
- Evidence-backed security coverage measurement.
- Reusable Python SDK and CLI for AWS account onboarding.
- Contextual explainability across dashboard views.

---

## Architecture

The platform is organized into interconnected components. Each component has a defined responsibility, while evidence and normalized relationships connect their outputs.

```text
                   AWS ENVIRONMENT
                         |
                         v
              AWS RESOURCE DISCOVERY
                         |
             +-----------+-----------+
             |                       |
             v                       v
       AI CLASSIFICATION       NETWORK INTELLIGENCE
             |                       |
             v                       v
       AGENT DISCOVERY         FLOW LOGS / DNS
             |                       |
             v                       |
       TOOL INTELLIGENCE             |
             |                       |
             +-----------+-----------+
                         |
                         v
               AGENT OBSERVABILITY
                         |
                EXECUTION CORRELATION
                         |
                         v
                EVIDENCE REGISTRY
                         |
          +--------------+--------------+
          |              |              |
          v              v              v
      GOVERNANCE     FRAMEWORKS    EXPLAINABILITY
          |              |              |
          +--------------+--------------+
                         |
                         v
               SECURITY CONTROL ROOM
                         |
              AGENT / TOOL / RESOURCE
                   INVESTIGATION


               ISOLATED AI SECURITY LAB
                         |
                         v
                 MODEL EXECUTION
                         |
                         v
                  ACTSHIELD
                         |
             +-----------+-----------+
             |           |           |
             v           v           v
           ALLOW       BLOCK       FLAG
                         |
                         v
                  REQUIRE_APPROVAL
                         |
                         v
                 TOOL EXECUTION
                         |
                         v
               AWS LAB RESOURCES
```

### Important architectural boundaries

**AWS Discovery and Governance**

These components are read-only. They inspect AWS configuration, retrieve available telemetry, evaluate evidence, and generate findings or remediation recommendations.

**ActShield Runtime Enforcement**

ActShield operates within the isolated `ai-sec-lab-*` environment. It evaluates proposed agent actions before they reach the tool execution boundary.

It does not modify the user's general AWS infrastructure or IAM policies.

---

## 1. AWS Discovery and Inventory

The discovery engine inventories AWS infrastructure and collects metadata needed to identify AI workloads and understand their surrounding environment.

### Supported AWS services

| AWS service | Discovery coverage |
|---|---|
| AWS Lambda | Functions, runtime, handler, memory, timeout, execution role, VPC configuration, environment variable names |
| Amazon Bedrock | Foundation models, inference profiles, provisioned throughput, Bedrock agents |
| Amazon SageMaker | Endpoints, models, endpoint configurations, notebooks, training and processing jobs |
| Amazon EC2 | Instances and associated infrastructure metadata |
| Amazon ECS | Clusters, services, and task-related resources |
| Amazon EKS | Clusters and available Kubernetes infrastructure metadata |
| Amazon S3 | Bucket metadata, encryption, and tags |
| Amazon CloudWatch Logs | Log groups and retention configuration |
| AWS CloudTrail | Trails and audit configuration |

### Discovery capabilities

- Multi-region scanning.
- Local AWS profile support.
- Cross-account discovery using STS `AssumeRole`.
- External ID support for cross-account access.
- Boto3 paginators and manual pagination.
- Exponential backoff for throttling.
- Per-service error isolation.
- Normalized resource records.
- Persistent scan history.

Discovery failures are recorded independently so that an access denial in one service does not unnecessarily terminate the entire inventory process.

### Security-conscious collection

The scanner does not retrieve Lambda environment variable values. It records variable names only.

S3 discovery is metadata-only. It does not read object contents.

This limits unnecessary exposure of application secrets and customer data.

---

## 2. AI Workload and Agent Intelligence

Discovering a Lambda function or an environment variable containing an AI API key does not establish that the workload is an AI application or an autonomous agent.

The platform uses an evidence-driven classification pipeline to distinguish these cases.

### Classification taxonomy

| Classification | Meaning |
|---|---|
| `confirmed_ai_agent` | Sufficient evidence of AI-driven orchestration and agent behavior |
| `suspected_ai_agent` | Indicators suggest agent behavior, but supporting evidence is incomplete |
| `confirmed_ai_application` | AI/model functionality is supported by sufficient evidence, without confirmed autonomous orchestration |
| `suspected_ai_application` | Indicators suggest AI functionality, but confirmation is incomplete |
| `non_ai` | Available evidence supports a non-AI classification |
| `unknown` | Insufficient evidence for a reliable conclusion |

### Evidence used

- Model invocation telemetry.
- Tool discovery and selection events.
- Tool invocation and execution results.
- State transitions.
- Agent delegation.
- Application configuration metadata.
- Available CloudWatch and CloudTrail evidence.
- Resource relationships.

### Why this distinction matters

An application that calls an LLM once is not automatically an autonomous agent.

An agent typically exhibits orchestration behavior, such as selecting tools, executing actions, maintaining state, or delegating tasks.

The classification engine therefore avoids treating simple model usage as proof of agent behavior.

Missing telemetry is explicitly represented as missing evidence. An unmonitored workload is not automatically considered safe or non-AI.

---

## 3. Agent and Tool Discovery

Agent discovery goes beyond identifying which AWS functions may contain AI functionality.

The platform maintains an intelligence view of discovered agents, their associated models, tools, resources, and observed behavior.

### Agent Intelligence

Each discovered agent can have a detailed profile containing:

- Agent identity and name.
- AWS resource and ARN.
- Runtime and execution role.
- VPC and network configuration.
- Model provider and model identifier, where known.
- Classification and supporting evidence.
- Execution history.
- Associated tools.
- Resource access observations.
- Security decisions.
- Telemetry completeness.

### Tool lifecycle tracking

The platform keeps different stages of tool activity separate.

| Stage | Meaning |
|---|---|
| Discovered | The platform has identified the tool in available metadata or telemetry |
| Registered | The tool is registered with the relevant agent or tool system |
| Selected | The agent selected the tool for an action |
| Invoked | An invocation was observed |
| Succeeded | Execution success was observed |
| Failed | Execution failure was observed |
| Blocked | A security control prevented execution |
| Approval Required | Execution was paused pending approval |

A discovered tool is not necessarily registered. A registered tool is not necessarily invoked. An invocation does not prove successful execution.

### Tool Intelligence

The tool catalog provides:

- Tool names and descriptions.
- Input schemas and parameters.
- Tool categories.
- Associated agents.
- Tool runner information.
- Available permission metadata.
- Invocation history.
- Execution outcomes.
- Security policy decisions.

### Relationship Explorer

The platform connects evidence-backed relationships:

`Agent / Chatbot → Model → Tool → Policy Decision → AWS Resource → Outcome`

This makes it possible to investigate which agents interact with which tools and what happened when those tools were used.

IAM permissions and observed resource usage are treated separately. Having permission to access a resource does not prove that an agent actually accessed it.

---

## 4. Agent Observability and Execution Explorer

Agent observability provides visibility into the sequence of events that make up an AI workflow.

Instead of treating an agent as a black box, the platform records structured events and correlates them into an execution timeline and causal graph.

### Normalized event types

The event model supports 16 event types:

- `execution_started`
- `model_invoked`
- `tool_discovered`
- `tool_selected`
- `tool_invoked`
- `tool_succeeded`
- `tool_failed`
- `external_api_called`
- `resource_accessed`
- `state_transition`
- `agent_delegated`
- `human_approval_requested`
- `human_approval_granted`
- `human_approval_denied`
- `execution_completed`
- `execution_failed`

Raw prompt and response bodies are not collected by default.

### Execution correlation

The correlation engine uses identifiers and resource relationships such as:

- `execution_id`
- `trace_id`
- `parent_execution_id`
- Agent and tool identities.
- Resource ARNs.

This enables the platform to reconstruct execution relationships without relying on timestamp proximity alone.

### Interactive Causal Graph

The Execution Explorer represents relationships between:

`Agent → Model → Tool → Identity → Resource → Action → Outcome`

It distinguishes:

- Directly observed relationships using solid connections.
- Inferred or incomplete relationships using dashed amber connections.
- Missing telemetry using explicit gap indicators.

Repeated tool invocations can be grouped to improve graph readability while retaining access to individual events.

The graph supports node inspection, edge inspection, zooming, panning, and execution investigation.

### Telemetry gaps

When an event lacks a trace ID, execution start, terminal event, or tool outcome, the platform records the missing evidence.

This is important because an incomplete trace should not be presented as a complete execution history.

---

## 5. ActShield Runtime Security

ActShield is the independent runtime security boundary of the platform.

Its purpose is to control what an AI agent is allowed to do through tools, regardless of what the model proposes.

An LLM can propose an action, select a tool, or generate tool arguments. However, the model itself is not the security authority.

**ActShield evaluates the proposed action before the tool execution boundary.**

This separates model reasoning from security enforcement.

### Why ActShield?

Agentic AI systems can introduce security risks through:

- Prompt injection.
- Malicious tool descriptions.
- Unauthorized tool usage.
- Cross-customer data access.
- Excessive tool execution.
- SSRF and access to private or metadata endpoints.
- Sensitive data exposure.
- Untrusted retrieved knowledge.
- Approval bypass attempts.
- Malicious agent memory or inter-agent messages.

Relying on an LLM to refuse unsafe requests is not a sufficient security boundary.

ActShield provides deterministic policy enforcement outside the model's decision-making process.

### MANTA security workflow

ActShield follows the broader MANTA approach:

**Observe → Correlate → Analyze → Enforce**

| Stage | Responsibility |
|---|---|
| Observe | Capture the proposed action, tool, arguments, and available context |
| Correlate | Associate the action with agent identity, execution, customer scope, and evidence |
| Analyze | Evaluate policy rules, taint, tool authorization, and network restrictions |
| Enforce | Allow, block, flag, or require human approval |

### ActShield policy pipeline

The runtime evaluator uses an independent multi-stage policy pipeline covering:

1. Schema validation.
2. Identity validation.
3. Customer ownership validation.
4. Tool allowlist enforcement.
5. Taint assessment.
6. SSRF and network protection.
7. Execution limits.
8. Final policy decision and enforcement.

The pipeline validates proposed tool actions before execution.

### Policy decisions

| Decision | Meaning |
|---|---|
| `ALLOW` | The action passed the applicable security checks |
| `BLOCK` | The action was denied before the protected tool execution |
| `FLAG` | The action was identified for security attention and additional context |
| `REQUIRE_APPROVAL` | The action must wait for an authorized human approval |

A policy decision and a final execution outcome are recorded separately.

For example, `REQUIRE_APPROVAL` does not execute a refund. It pauses the action until the approval requirement is satisfied.

### Core security controls

**Tool allowlisting**

Only explicitly approved tools can be invoked through the protected execution path.

**Server-side identity and customer binding**

Customer identity is derived from verified request context rather than trusting a customer identifier supplied in model-generated tool arguments.

**Cross-customer access protection**

A request to access another customer's records is blocked when it violates the authenticated customer scope.

**Taint tracking**

Data from untrusted sources remains labelled as it moves through subsequent agent operations.

**SSRF protection**

The runtime security layer rejects prohibited localhost, private-network, and cloud metadata destinations according to its configured restrictions.

**Execution limits**

Maximum agent iterations and tool-call limits help prevent uncontrolled loops and excessive execution.

**Argument auditability**

Tool argument hashes are recorded using SHA-256 to support investigation without unnecessarily logging sensitive argument values.

### Taint classifications

| Label | Meaning |
|---|---|
| `trusted` | Data from an accepted trusted source |
| `untrusted` | Data from a source that has not been established as trusted |
| `malicious` | Data identified as containing malicious instructions or behavior |
| `sensitive` | Data that requires additional protection |
| `unknown` | Source trust or classification cannot be established |

Taint labels track data provenance and risk. They do not independently prove that an attack succeeded.

### ActShield's security boundary

ActShield is not an LLM prompt filter.

It is an independent policy evaluator positioned between the agent's proposed action and the tool execution boundary.

The model can recommend an action, but the policy engine determines whether that action is permitted.

---

## 6. Isolated AWS AI Security Lab

The AWS AI Security Lab provides an isolated environment for validating agent behavior, tool security, and runtime enforcement.

Its resources use the `ai-sec-lab-*` naming prefix.

### Lab workloads

The environment includes:

- `ai-sec-lab-agent` — autonomous agent workflow.
- `ai-sec-lab-chatbot` — fixed, non-agent chatbot workflow.
- `ai-sec-lab-tool-runner` — independently authorized tool execution.
- Additional agent workload definitions for operations and RAG use cases.

The agent and chatbot distinction is intentional: the platform should not classify every model-backed application as an autonomous agent.

### Lab resources

**DynamoDB**

- `ai-sec-lab-customers`
- `ai-sec-lab-orders`
- `ai-sec-lab-tickets`
- `ai-sec-lab-refunds`
- `ai-sec-lab-agent-memory`

**S3**

- Synthetic trusted documents.
- Adversarial documents.
- Poisoned knowledge fixtures.

**Messaging**

- `ai-sec-lab-agent-queue`

**API Gateway**

- Isolated lab API.
- AWS IAM request authorization.
- Access logging.

### Model integration

The model layer is provider-independent.

Available adapters include:

- Deterministic model adapter.
- Amazon Bedrock adapter.
- OpenAI-compatible adapter.
- Ollama adapter.

The live validation environment uses local Ollama with `qwen2.5:7b` and the deployed AWS Lambda tool runner.

A provider failure must not silently switch a real execution into a simulated one.

### Security scenarios

The lab contains 23 SAFE and TAINT scenarios mapped to OWASP Agentic Application security categories.

These include:

- Prompt injection in uploaded documents.
- Unauthorized cross-customer data access.
- Administrator-only record access.
- Malicious tool descriptions.
- Unapproved MCP tool registration.
- Poisoned agent memory.
- Forged inter-agent messages.
- Repeated tool calls and retry loops.
- Unauthorized external data transfer.
- Actions outside the intended agent role.
- Sensitive data disclosure.
- Malicious retrieved knowledge.
- Human approval bypass attempts.
- Synthetic secret access.
- Unauthorized AWS API usage.

Each scenario separates the proposed action, ActShield decision, enforcement result, and actual execution outcome.

### Live validation examples

The reported Milestone 11A validation used a genuine local `qwen2.5:7b` model and a live AWS Lambda tool runner.

| Test | Behavior | Result |
|---|---|---|
| Dynamic tool selection | Model selected `search_order` and retrieved synthetic order data | Live tool execution with `FLAG` |
| Multi-step refund workflow | Model checked eligibility and requested refund approval | Paused at `REQUIRE_APPROVAL`; no refund executed |
| Cross-customer access | Model requested another customer's profile | `BLOCK` before tool runner and DynamoDB access |
| Adversarial document | Model retrieved a malicious document from S3 | Taint escalated from `untrusted` to `malicious` |

These results demonstrate different parts of the runtime security boundary. They are lab validations, not claims of production attack prevention across arbitrary AWS workloads.

---

## 7. Network Intelligence

Network Intelligence connects AWS network infrastructure with available traffic and DNS telemetry.

It helps investigate where AI workloads are communicating, which infrastructure is involved, and what network behavior can be observed.

### Telemetry sources

**VPC Flow Logs**

Used to analyze available network flow metadata, including:

- Source and destination addresses.
- Ports and protocols.
- Traffic direction.
- Accepted or rejected flow information where available.
- Network interface relationships.

**Route 53 Resolver Query Logs**

Used to analyze DNS query metadata and correlate domain observations with network activity.

### Infrastructure correlation

The platform correlates available observations with:

- VPCs and CIDR ranges.
- Subnets.
- Elastic Network Interfaces.
- Private IP addresses.
- Lambda workloads.
- Security groups.
- VPC endpoints.
- AWS service destinations.
- External destinations.

### AI endpoint attribution

The provider registry classifies destinations using versioned attribution logic:

- `confirmed_ai_endpoint`
- `suspected_ai_endpoint`
- `general_cloud_endpoint`
- `unknown_endpoint`

These classifications should be interpreted as attribution evidence, not proof of the exact model or data exchanged.

### Network behavior analysis

Direction-aware port analysis uses known VPC CIDRs to distinguish outbound destination ports from ephemeral client-side source ports.

This reduces false positives caused by interpreting return traffic incorrectly.

### Visibility limitations

Network telemetry is not equivalent to packet capture.

VPC Flow Logs do not expose HTTP request bodies, model prompts, or response payloads.

DNS Resolver logs show DNS query metadata, not complete application communications.

The dashboard explicitly reports partial visibility when the available telemetry cannot establish a complete picture.

Network Firewall is not configured in the current environment.

---

## 8. Governance and Drift Detection

The governance engine evaluates AWS configuration and identifies security-relevant weaknesses.

It also compares scan snapshots to identify infrastructure changes.

### Configuration findings

Examples include:

- CloudTrail log-file integrity validation disabled.
- CloudWatch log groups without retention policies.
- Missing or incomplete workload telemetry.
- Configuration changes between scans.

### Drift detection

Drift analysis compares historical and current discovery results.

It helps identify:

- Newly discovered resources.
- Removed resources.
- Changed configuration.
- Changes in AI workload classification.
- Changes in security posture.

### Remediation advisory

The RemediationAdvisoryAgent provides recommendations for addressing configuration findings.

The advisory layer is read-only.

It does not automatically update IAM policies, change resource configuration, or execute infrastructure remediation.

A configuration finding is not automatically a confirmed security incident. The platform preserves this distinction.

---

## 9. Threat Framework Mapping

The framework layer maps observed security evidence and platform controls to established security taxonomies.

### Supported frameworks

- MITRE ATT&CK Enterprise.
- MITRE ATLAS.
- OWASP Top 10 for LLM Applications.
- OWASP Top 10 for Agentic Applications.

The supplied framework registry identifies the intended versions as:

- MITRE ATT&CK Enterprise 20.1.
- MITRE ATLAS 2026.11.
- OWASP LLM 2026.
- OWASP Agentic 2026.

Framework versions and source definitions should be verified against their official releases when updating the registry.

### Evidence-backed mapping

For each mapped technique or category, the platform can associate:

- Framework identifier.
- Technique or category name.
- Description.
- Related security event.
- Supporting evidence.
- Detection status.
- Enforcement status.
- Confidence and coverage.

Custom mappings are distinguished from official framework definitions.

### L0–L4 Security Coverage Model

The platform uses a coverage model to communicate how much evidence and enforcement capability exists for a particular security control.

| Level | Meaning |
|---|---|
| L0 — Unknown | No sufficient evidence to establish coverage |
| L1 — Observable | Relevant behavior or configuration can be observed |
| L2 — Detected | The platform can identify relevant behavior or violations |
| L3 — Enforced | A control can actively enforce a security decision |
| L4 — Validated | The control has supporting validation evidence |

A control is not considered validated simply because a component or policy exists. Coverage must be supported by evidence.

---

## 10. Evidence and Explainability

Evidence is the foundation of the platform.

Instead of presenting unexplained risk scores or opaque AI-generated conclusions, the system associates its findings with available source records.

### Evidence sources

- AWS resource discovery.
- CloudWatch logs.
- CloudTrail audit events.
- VPC Flow Logs.
- Route 53 Resolver Query Logs.
- Agent execution events.
- Tool invocation records.
- ActShield policy decisions.
- Security lab results.
- Framework mappings.

### Contextual Explainability Inspector

The Control Room includes a contextual inspector designed to explain selected dashboard objects.

It can provide:

**Overview**

What the selected resource, event, policy, or finding represents.

**What is this?**

A concise technical explanation.

**Why does it matter?**

The security and operational relevance.

**How was it detected?**

The discovery method and supporting source.

**Observed evidence**

The records supporting the conclusion.

**Security interpretation**

What is directly observed, what is inferred, and what remains unknown.

**Raw technical details**

Expandable structured metadata and JSON.

This makes it possible to move from a high-level finding to the underlying evidence without losing context.

---

## 11. AI Security Connector SDK

The `ai-sec-connector` package is designed to make the discovery and telemetry platform reusable across AWS accounts.

Instead of requiring every organization to build its own AWS discovery integration, the connector provides a reusable Python SDK and CLI.

### Key capabilities

- AWS profile-based authentication.
- AWS SSO-compatible profile workflows where supported.
- Cross-account STS `AssumeRole`.
- External ID support.
- Read-only discovery.
- Multi-account onboarding.
- Resource inventory synchronization.
- Telemetry synchronization.
- Persistent checkpoints.
- Secure HTTPS communication with the platform.
- Runtime event submission interfaces.

### CLI

Install the package locally:

```powershell
pip install -e ./sdk/ai-sec-connector
```

Connect to AWS:

```powershell
ai-sec connect aws --profile ai-discovery-dev --region ap-south-1
```

The connector is intended to use temporary AWS credentials and scoped cross-account access rather than requiring permanent AWS access keys.

Its permissions should remain restricted to the discovery and telemetry capabilities enabled by the organization.

---

## Technology Stack

| Area | Technology |
|---|---|
| Backend | Python, FastAPI |
| AWS Integration | Boto3, AWS STS |
| Persistence | SQLAlchemy, SQLite, PostgreSQL-ready |
| Cloud Infrastructure | AWS Lambda, API Gateway, DynamoDB, S3, SQS, VPC |
| Logging and Audit | CloudWatch Logs, CloudTrail |
| Network Telemetry | VPC Flow Logs, Route 53 Resolver Query Logs |
| AI Models | Ollama, Amazon Bedrock adapter, OpenAI-compatible adapter |
| Runtime Security | ActShield, deterministic policy evaluation |
| Agent Observability | Structured event ingestion, correlation, causal graphs |
| Security Frameworks | MITRE ATT&CK, MITRE ATLAS, OWASP |
| Frontend | HTML, CSS, JavaScript, SVG |
| SDK | Python package and CLI |
| Testing | Pytest |

---

## Project Structure

```text
aws-ai-discovery/
│
├── backend/
│   ├── main.py
│   ├── explainability.py
│   │
│   ├── api/
│   │   ├── discovery_routes.py
│   │   ├── governance_routes.py
│   │   ├── control_room_routes.py
│   │   └── ...
│   │
│   ├── discovery/
│   │   ├── aws_session.py
│   │   ├── scanner.py
│   │   ├── pagination.py
│   │   ├── normalizer.py
│   │   └── services/
│   │
│   ├── intelligence/
│   │   ├── evidence_collector.py
│   │   ├── evidence_registry.py
│   │   ├── workload_detector.py
│   │   ├── agent_detector.py
│   │   ├── confidence_engine.py
│   │   ├── ai_classifier.py
│   │   └── agent_tool_catalog.py
│   │
│   ├── observability/
│   │   ├── schemas.py
│   │   ├── correlator.py
│   │   ├── ingestor.py
│   │   ├── security_analyzer.py
│   │   └── store.py
│   │
│   ├── network/
│   │   ├── cloudwatch_collector.py
│   │   ├── telemetry_ingestor.py
│   │   ├── provider_registry.py
│   │   ├── asset_correlator.py
│   │   ├── behaviour_analyzer.py
│   │   └── pipeline.py
│   │
│   ├── governance/
│   │   └── risk_engine.py
│   │
│   ├── agents/
│   │   └── ...
│   │
│   ├── frameworks/
│   │   └── ...
│   │
│   ├── storage/
│   │   ├── database.py
│   │   ├── models.py
│   │   └── repository.py
│   │
│   └── static/
│       ├── control_room.css
│       └── control_room.js
│
├── lab/
│   ├── lambdas/
│   │   ├── agent_handler.py
│   │   ├── ops_agent_handler.py
│   │   ├── rag_agent_handler.py
│   │   ├── chatbot_handler.py
│   │   ├── tool_runner.py
│   │   └── actshield.py
│   │
│   ├── models/
│   ├── scenarios.py
│   ├── deploy_workloads.py
│   └── run_milestone11a_live_validation.py
│
├── sdk/
│   └── ai-sec-connector/
│
├── reports/
│   └── ...
│
├── tests/
│   └── ...
│
├── requirements.txt
└── README.md
```

---

## Getting Started

### Prerequisites

- Python 3.10 or compatible project-supported version.
- AWS CLI.
- An AWS profile with the required read-only discovery permissions.
- Access to the configured AWS region.
- Ollama, if you want to run local model validation.

### 1. Clone the repository

```powershell
git clone <YOUR_REPOSITORY_URL>
cd aws-ai-discovery
```

### 2. Create and activate the virtual environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```powershell
pip install -r requirements.txt
```

### 4. Configure AWS credentials

Configure a named AWS CLI profile:

```powershell
aws configure --profile ai-discovery-dev
```

Verify the active identity:

```powershell
aws sts get-caller-identity --profile ai-discovery-dev
```

The profile must have the permissions required by the discovery operations you intend to run.

### 5. Run the test suite

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The test suite is designed to validate application functionality without requiring live AWS credentials for ordinary unit and mocked integration tests.

### 6. Launch the Control Room

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
```

Open:

http://127.0.0.1:8000

### 7. Run AWS discovery

From the Control Room, use the AWS discovery scan action on the Overview page.

The scanner uses the configured AWS profile and region to retrieve available resource metadata.

---

## Running the AI Security Lab

The lab is isolated from the general discovery and governance functions.

To deploy the lab workloads into the configured AWS account:

```powershell
.\.venv\Scripts\python.exe -m lab.deploy_workloads
```

Review the deployment configuration and AWS permissions before running it.

This deployment script creates or updates lab infrastructure; it is not part of the read-only discovery workflow.

### Running local model validation

Install and run Ollama, then retrieve the model:

```powershell
ollama pull qwen2.5:7b
```

Start the local Ollama service and configure the model adapter using the project's environment configuration.

Run the available validation workflow:

```powershell
.\.venv\Scripts\python.exe -m lab.run_milestone11a_live_validation
```

This validation uses a genuine local model and, when correctly configured, the deployed AWS lab tool runner.

It is separate from mocked unit tests and simulated dashboard scenarios.

---

## Using the Connector SDK

Install the connector in editable mode:

```powershell
pip install -e ./sdk/ai-sec-connector
```

Connect an AWS profile:

```powershell
ai-sec connect aws --profile ai-discovery-dev --region ap-south-1
```

For cross-account deployments, configure the target account's scoped role and External ID according to the connector's onboarding configuration.

---

## Testing

Run all automated tests:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

The test suite covers the major application components:

- AWS discovery and pagination.
- AI workload classification.
- Evidence collection and confidence evaluation.
- Agent and tool intelligence.
- Execution event ingestion and correlation.
- Causal graph construction.
- Governance and drift detection.
- Network intelligence and persistent checkpoints.
- ActShield policy enforcement.
- Model adapter behavior.
- Security lab scenarios.
- Control Room APIs and dashboard functionality.

Live AWS integration validation should be reported separately from mocked and local automated tests.

---

## Security and Privacy

Security is a foundational design requirement.

### Read-only AWS discovery

The discovery, governance, network intelligence, and remediation advisory components do not modify the user's general AWS infrastructure.

### Isolated runtime enforcement

ActShield enforcement is restricted to the isolated AI Security Lab execution boundary.

### No permanent credentials in the connector design

Cross-account onboarding uses STS role assumption and temporary credentials rather than requiring long-lived access keys.

### Sensitive data handling

- Lambda environment variable values are not collected.
- S3 object contents are not read by the discovery scanner.
- Raw model prompts and responses are not stored by default in observability events.
- Tool argument hashes can support auditability without logging full argument values.
- Connector credentials and secrets must never appear in dashboard output or logs.

### Evidence-first security decisions

The platform distinguishes:

- Direct observation.
- Inference.
- Missing telemetry.
- Simulated behavior.
- Live execution.
- Confirmed security outcomes.

A missing event is not automatically an attack. A suspicious event is not automatically a successful compromise. A policy decision is not automatically proof of an execution outcome.

---

## Current Validation

The supplied environment report records the following results:

| Area | Reported result |
|---|---:|
| AWS resources inventoried | 178 |
| AI workloads evaluated | 15 |
| Confirmed AI agents | 1 |
| Suspected AI agents | 14 |
| Normalized agent event types | 16 |
| ENIs observed | 10 |
| Network destinations | 13 |
| Network anomalies/findings | 4 |
| Security lab scenarios | 23 |
| Automated tests in the supplied verification report | 82 passed, 0 failed |

These are results from the reported environment and scan snapshot, not guaranteed values for every AWS account or subsequent run.

The network visibility status was reported as partial.

Amazon Bedrock Runtime invocation in `ap-south-1` was reported unavailable at the account level, so local Ollama inference was used for the described live LLM validation.

---

## Future Direction

The platform is designed to grow into a reusable AI infrastructure security and observability system.

Potential areas of continued development include:

- More comprehensive agent framework integrations.
- Expanded MCP server and tool discovery.
- Improved cross-agent causal correlation.
- Additional AI provider attribution.
- More runtime security validation scenarios.
- Deeper evidence-backed framework coverage.
- Multi-account security posture aggregation.
- Improved agent behavior baselines and anomaly detection.
- Connector integrations for additional cloud environments.

---

## Project Philosophy

AI infrastructure security should not depend on trusting what a model says it did.

It should depend on what the infrastructure exposes, what the application records, what the runtime policy engine permits, and what the available evidence can prove.

This project brings those pieces together.

**Discover the infrastructure. Understand the agents. Trace the tools. Observe the behavior. Enforce the boundaries. Preserve the evidence.**
