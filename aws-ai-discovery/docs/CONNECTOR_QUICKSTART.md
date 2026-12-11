# Connector Quickstart (`ai-sec-connector`)

Connect any AWS account to the **AI Security Control Room** in under 2 minutes without cloning the repository.

## 1. Install
```bash
pip install ai-sec-connector
```

## 2. Configure & Connect (Local AWS Profile / SSO)
```bash
ai-sec configure --control-room-url http://127.0.0.1:8000 --profile my-aws-profile --region ap-south-1
ai-sec connect aws
ai-sec doctor
```

## 3. Scan & Sync to Control Room
```bash
ai-sec scan
ai-sec sync
ai-sec status
```

## 4. Disconnect & Revoke
```bash
ai-sec disconnect
```
