# AWS AI Resource Discovery Engine

Modular, read-only AWS resource discovery engine for the **AWS AI Discovery, Observability and Governance Platform**. Inventories resources across 9 AWS services, normalizes them into a unified JSON schema, isolates per-service failures, and exposes both a CLI and FastAPI endpoints.

## Architecture

```
aws-ai-discovery/
├── backend/
│   ├── main.py                     # FastAPI application entrypoint
│   ├── cli.py                      # Local CLI runner
│   ├── api/
│   │   └── routes.py               # /api/v1/discovery/* endpoints
│   └── discovery/
│       ├── aws_session.py          # Profile + STS AssumeRole (ExternalId) session manager
│       ├── scanner.py              # Multi-region orchestrator & JSON report writer
│       ├── store.py                # Thread-safe in-memory scan store
│       ├── pagination.py           # Boto3 paginators, manual pagination, exponential backoff
│       ├── normalizer.py           # Common NormalizedResource schema helpers
│       ├── exceptions.py           # Typed AWS error classification
│       ├── logging_config.py       # Structured JSON logging with credential redaction
│       ├── schemas/
│       │   └── resource.py         # Pydantic v2 models
│       └── services/
│           ├── base.py
│           ├── lambda_discovery.py
│           ├── bedrock_discovery.py
│           ├── sagemaker_discovery.py
│           ├── ec2_discovery.py
│           ├── ecs_discovery.py
│           ├── eks_discovery.py
│           ├── s3_discovery.py
│           ├── cloudwatch_discovery.py
│           └── cloudtrail_discovery.py
├── tests/
│   ├── conftest.py
│   ├── test_services.py
│   ├── test_scanner_and_resilience.py
│   └── test_api.py
├── requirements.txt
└── test.py
```

## Setup

Activate the virtual environment and install dependencies:

```powershell
cd C:\Users\TARUN\ASSIGNMENT_TRUVAN\aws-ai-discovery
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

For running unit tests locally:

```powershell
pip install pytest httpx
```

## Running Locally

### 1. Run Unit & Integration Tests (No AWS Credentials Required)

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

Run only the Phase 6 validation suite (synthetic A-G scenarios, 10 agent behaviours, E2E pipeline):

```powershell
.\.venv\Scripts\python.exe -m pytest -v tests/test_phase6_validation.py
```

### 2. Run the Discovery & Classification CLIs

Phase 1 (Discovery):
```powershell
.\.venv\Scripts\python.exe -m backend.cli --profile ai-discovery-dev --regions ap-south-1
```

Phase 2 (AI Workload Classification on latest report):
```powershell
.\.venv\Scripts\python.exe -m backend.intelligence.pipeline --report reports/latest_report.json --profile ai-discovery-dev
```

Scan multiple regions or a subset of services:

```powershell
.\.venv\Scripts\python.exe -m backend.cli --profile ai-discovery-dev --regions ap-south-1 us-east-1 --services lambda bedrock sagemaker ec2 s3
```

Cross-account scan via STS AssumeRole with ExternalId:

```powershell
.\.venv\Scripts\python.exe -m backend.cli --profile ai-discovery-dev --regions ap-south-1 --role-arn arn:aws:iam::111122223333:role/DiscoveryReadOnly --external-id your-external-id
```

Reports are saved to `reports/discovery_report_<scan_id>.json` and `reports/latest_report.json`.

### 3. Run the FastAPI Server

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --port 8000
```

Available endpoints:
- `GET /` (Interactive Observability & Governance Dashboard)
- `POST /api/v1/platform/run` (Unified Phase 1 -> 2 -> 3 -> DB pipeline)
- `POST /api/v1/discovery/scan`
- `GET /api/v1/discovery/resources` (supports `scan_id`, `service`, `region`, `resource_type`, `limit`, `offset`)
- `GET /api/v1/discovery/summary` (supports optional `scan_id`)
- `GET /api/v1/discovery/scans/{scan_id}`
- `POST /api/v1/workloads/analyze`
- `GET /api/v1/workloads`, `GET /api/v1/workloads/{workload_id}`, `GET /api/v1/workloads/{workload_id}/evidence`
- `GET /api/v1/agents`, `GET /api/v1/discovery/evidence-summary`
- `POST /api/v1/governance/evaluate`, `GET /api/v1/governance/findings`, `GET /api/v1/governance/summary`
- `POST /api/v1/agents/drift/analyze`, `GET /api/v1/agents/remediation`

Example `POST /api/v1/discovery/scan` request body:

```json
{
  "regions": ["ap-south-1"],
  "services": ["lambda", "bedrock", "sagemaker", "ec2", "ecs", "eks", "s3", "cloudwatch", "cloudtrail"],
  "profile_name": "ai-discovery-dev",
  "save_report": true
}
```

## Required Read-Only IAM Permissions by Module

All discovery modules are strictly read-only. Never grant `s3:GetObject`, `lambda:InvokeFunction`, or write permissions.

| Module | Required IAM Actions |
| --- | --- |
| **Session / Identity** | `sts:GetCallerIdentity`, `sts:AssumeRole` (cross-account only) |
| **Lambda** (`lambda_discovery.py`) | `lambda:ListFunctions`, `lambda:ListTags` |
| **Bedrock** (`bedrock_discovery.py`) | `bedrock:ListFoundationModels`, `bedrock:ListProvisionedModelThroughputs`, `bedrock:ListInferenceProfiles`, `bedrock:ListAgents` |
| **SageMaker** (`sagemaker_discovery.py`) | `sagemaker:ListEndpoints`, `sagemaker:ListEndpointConfigs`, `sagemaker:ListModels`, `sagemaker:ListNotebookInstances`, `sagemaker:ListTrainingJobs`, `sagemaker:ListProcessingJobs` |
| **EC2** (`ec2_discovery.py`) | `ec2:DescribeInstances` |
| **ECS** (`ecs_discovery.py`) | `ecs:ListClusters`, `ecs:DescribeClusters`, `ecs:ListServices`, `ecs:DescribeServices`, `ecs:ListTaskDefinitions`, `ecs:DescribeTaskDefinition` |
| **EKS** (`eks_discovery.py`) | `eks:ListClusters`, `eks:DescribeCluster`, `eks:ListNodegroups`, `eks:DescribeNodegroup` |
| **S3** (`s3_discovery.py`) | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketEncryption`, `s3:GetBucketTagging` |
| **CloudWatch Logs** (`cloudwatch_discovery.py`) | `logs:DescribeLogGroups`, `logs:ListTagsForResource` |
| **CloudTrail** (`cloudtrail_discovery.py`) | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, `cloudtrail:ListTags` |
