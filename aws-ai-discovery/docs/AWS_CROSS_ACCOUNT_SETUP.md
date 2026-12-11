# AWS Cross-Account Setup (STS AssumeRole + ExternalId)

For hosted or multi-account deployments, deploy the read-only CloudFormation template at `/api/v1/connectors/cloudformation-template` (`packages/ai-sec-connector/ai_sec_connector/onboarding/cross-account-role.yaml`).

## Steps
1. Open **Connectors** in the AI Security Control Room and click **Register Connector** to generate a unique `ExternalId`.
2. Download the CloudFormation template.
3. Deploy in the target AWS account:
```bash
aws cloudformation deploy \
  --template-file ai-sec-cross-account-role.yaml \
  --stack-name ai-sec-control-room-readonly \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TrustedConnectorPrincipalArn=arn:aws:iam::111122223333:root \
    ExternalId=<GENERATED_EXTERNAL_ID> \
    EnableTelemetryPermissions=true
```
4. Connect using the output `RoleArn`:
```bash
ai-sec connect aws --role-arn arn:aws:iam::<TARGET_ACCOUNT>:role/ai-sec-control-room-readonly-ap-south-1 --external-id <GENERATED_EXTERNAL_ID>
ai-sec sync
```
