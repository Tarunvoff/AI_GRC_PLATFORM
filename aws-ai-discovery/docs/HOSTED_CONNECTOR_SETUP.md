# Hosted Connector Setup

1. Register the customer's AWS account in **Control Room → Connectors** (`POST /api/v1/connectors/register`) to obtain a unique `ExternalId` and scoped `Bearer` token.
2. Customer deploys `cross-account-role.yaml` trusting your hosted connector principal ARN with `ExternalId`.
3. Hosted worker assumes the customer's read-only role via STS and runs `AISecurityConnector(role_arn=..., external_id=..., connector_token=...).sync()`.
4. Customer can revoke access anytime via **Connectors → Revoke**, `ai-sec disconnect`, or deleting the CloudFormation stack.
