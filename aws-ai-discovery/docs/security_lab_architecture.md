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
