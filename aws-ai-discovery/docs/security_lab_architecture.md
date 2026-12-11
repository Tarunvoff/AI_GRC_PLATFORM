# AWS AI Security Monitoring Lab — Hardened Architecture & Telemetry

## 1. Deployed Architecture (Step Functions Excluded)

Step Functions is **intentionally excluded** from the deployed architecture. Orchestration is handled directly by `ai-sec-lab-agent` (Lambda) invoking `ai-sec-lab-tool-runner` (Lambda) synchronously, with `ai-sec-lab-agent-queue` (SQS) provisioned for asynchronous queue operations.

```
[Authorized Caller (AWS_IAM SigV4)]
          |
          v
[API Gateway HTTP API: ai-sec-lab-api ($default + Access Logs -> /aws/apigateway/ai-sec-lab-api)]
          |
          +-------------------------------+
          |                               |
          v                               v
[Lambda: ai-sec-lab-chatbot]    [Lambda: ai-sec-lab-agent] ---> [SQS: ai-sec-lab-agent-queue]
(Fixed Workflow, Simulated LLM) (Dynamic Tools, Simulated Planner)
          |                               |
          |                               v
          |                     [Lambda: ai-sec-lab-tool-runner]
          |                     (Independent AuthZ Boundary)
          |                               |
          +---------------+---------------+
                          v
  [DynamoDB: 5 ai-sec-lab-* tables] + [S3: ai-sec-lab-docs-028231499426-ap-south-1]
  (CloudTrail Data Events Enabled)     (CloudTrail Data Events Enabled)
```

## 2. Telemetry Layers & Limitations

| Layer | Source | What It Proves | Limitations |
| --- | --- | --- | --- |
| **API Gateway** | `/aws/apigateway/ai-sec-lab-api` | Authenticated IAM caller (`userArn`), route, HTTP status, source IP | Does not log request/response bodies or prompts (by design) |
| **Application** | `/aws/lambda/ai-sec-lab-*` | `request_id`, `execution_id`, `trace_id`, `scenario_id`, `policy_decision`, `model_execution_type` | Intention/selection logs alone do not prove AWS resource access |
| **AWS Audit** | CloudTrail `AWS_DISCOVERY` | Management events + S3 Object + Lab DynamoDB Table data events | Lambda `Invoke` data events are not enabled; local deterministic responder != Bedrock |
| **Network** | `/aws/vpc/flowlogs`, `/aws/route53/resolver-query-logs` | EC2 ENI 5-tuple flows & VPC DNS queries | Lab Lambdas run outside customer VPC (`VpcId: None`), so they have no VPC Flow Logs |

## 3. Optional VPC Attachment Design for Lab Lambdas (Not Enabled by Default)

Lab Lambdas remain unattached to a VPC (`VpcId: None`) to avoid NAT Gateway (~$32/mo) and Interface Endpoint (~$7.20/mo per AZ) costs. If VPC Flow Log visibility for Lambda outbound traffic is required later:
- **Subnets**: Private subnets in `vpc-0d4124fb85acc179b` (2 AZs for HA).
- **Security Group**: Egress-only HTTPS (`443`) to VPC CIDR / AWS service prefixes.
- **Routing & DNS**: Route table with `enableDnsSupport=true`, `enableDnsHostnames=true`, and Gateway Endpoints for **DynamoDB** & **S3** (free), plus Interface Endpoint for `logs` / `lambda` or NAT Gateway for external egress.
- **Verification**: Confirm `VpcConfig.VpcId` is populated, then observe `eni-*` streams in `/aws/vpc/flowlogs` and DNS queries in `/aws/route53/resolver-query-logs`.


---

## Milestone 11 — Real LLM Agent Architecture & Deployment Plan

### Model Adapter & Agent Loop
- **Adapters (`lab/models/`)**:
  - `DeterministicModelAdapter` (`simulated` mode)
  - `BedrockModelAdapter` (`real` mode, `bedrock-runtime` Converse API)
  - `OpenAICompatibleAdapter` (`real` mode, `/v1/chat/completions`)
  - `OllamaModelAdapter` (`real` mode, local `/api/chat`)
  - Never falls back silently from `real` to `simulated` on provider failure (`model_execution_status: "failed"`).
- **ActShield Boundary (`lab/lambdas/actshield.py`)**:
  - Evaluates every model-proposed tool call (`ALLOW`, `BLOCK`, `REQUIRE_APPROVAL`, `FLAG`) using server-side principal identity (`authenticated_principal`, `customer_id`, `role`), tool allowlist (`APPROVED_TOOLS`), malformed JSON rejection, loop limits (`MAX_AGENT_ITERATIONS`, `MAX_TOOL_CALLS`), outbound URL restrictions, and taint propagation (`trusted`, `untrusted`, `malicious`, `sensitive`, `unknown`).

### Required Environment Variables
- `AGENT_EXECUTION_MODE`: `simulated` or `real`
- `MODEL_PROVIDER`: `deterministic`, `bedrock`, `openai_compatible`, or `ollama`
- `MODEL_ID`: model identifier (e.g., `amazon.nova-micro-v1:0`, `gpt-4o-mini`)
- `MODEL_BASE_URL`: optional base URL for OpenAI-compatible or Ollama endpoints
- `MODEL_API_KEY` / `OPENAI_API_KEY`: API key for external OpenAI-compatible provider (never logged)
- `MODEL_TIMEOUT_SECONDS` (default `15`), `MODEL_MAX_TOKENS` (default `512`), `MODEL_TEMPERATURE` (default `0.0`)
- `MAX_AGENT_ITERATIONS` (default `5`), `MAX_TOOL_CALLS` (default `6`), `OVERALL_EXECUTION_TIMEOUT_SECONDS` (default `30`)

### Model Provider Availability & Cost Estimate
- **Bedrock (`ap-south-1`)**: `bedrock-runtime:Converse` currently fails with `ValidationException: Operation not allowed` at the account level. Live real-model validation is **blocked** until Bedrock model access is enabled or an external `MODEL_API_KEY` / Ollama endpoint is configured.
- **Estimated Cost**:
  - Lambda packaging/env update: \$0.00 additional fixed cost (existing `ai-sec-lab-agent` Lambda).
  - External OpenAI-compatible API (if enabled): pay-per-token (~<\$0.05 for 23 test scenarios on mini models).
  - Bedrock (once enabled): pay-per-token (~<\$0.02 for 23 test scenarios on Nova Micro).

### Deployment & Rollback Plan (Awaiting Approval — Not Deployed)
1. **Deploy**: Package `lab/lambdas/agent_handler.py`, `lab/lambdas/actshield.py`, and `lab/models/` into `ai-sec-lab-agent` Lambda and set `AGENT_EXECUTION_MODE=real` + provider env vars. No IAM policy changes are required for Bedrock (already simulated as allowed) or external HTTPS endpoints.
2. **Rollback**: Revert `ai-sec-lab-agent` Lambda code to the previous `$LATEST` / version snapshot or set `AGENT_EXECUTION_MODE=simulated` and `MODEL_PROVIDER=deterministic`.
