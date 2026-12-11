# ai-sec-connector

Standalone, read-only Python SDK and CLI (`ai-sec`) for connecting AWS accounts to the **AI Security Control Room**.

```bash
pip install ai-sec-connector
ai-sec configure --control-room-url http://127.0.0.1:8000 --profile my-aws-profile --region ap-south-1
ai-sec connect aws
ai-sec scan
ai-sec sync
```
