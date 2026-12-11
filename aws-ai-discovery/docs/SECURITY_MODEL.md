# Security Model

- **Read-only AWS posture**: No IAM, Lambda, S3, or VPC mutations by the connector; no S3 object-body reads; no environment-variable secret value reads.
- **Zero permanent credentials**: Uses local AWS SSO/profile or short-lived STS `AssumeRole` credentials with mandatory `ExternalId`.
- **Authenticated ingestion**: Every `/api/v1/connectors/ingest/*` call requires a scoped `Bearer` token; tokens are stored as SHA-256 hashes and immediately revocable.
- **Tenant & Account Binding**: `tenant_id` and `account_id` are derived from the authenticated connector record—mismatched account IDs return `403`.
- **No raw prompt/response storage by default**: Execution events and tool arguments are hashed/redacted.
