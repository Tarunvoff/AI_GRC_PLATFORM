# `ai-sec-connector` SDK & CLI Reference

## Python SDK
```python
from ai_sec_connector import AISecurityConnector

connector = AISecurityConnector(
    control_room_url="http://127.0.0.1:8000",
    aws_profile="ai-discovery-dev",
    region="ap-south-1",
)
connector.connect()
report = connector.discover()
connector.sync()

connector.emit_event({
    "execution_id": "exec-1",
    "workload_id": "my-agent",
    "agent_id": "my-agent",
    "event_type": "tool_selected",
    "tool_name": "search_order",
    "policy_decision": "ALLOW",
})
```

## CLI Commands
- `ai-sec configure --control-room-url <URL> --profile <PROFILE> --region <REGION>`
- `ai-sec connect aws [--role-arn <ARN> --external-id <ID>]`
- `ai-sec status`
- `ai-sec scan`
- `ai-sec sync`
- `ai-sec doctor`
- `ai-sec disconnect`
