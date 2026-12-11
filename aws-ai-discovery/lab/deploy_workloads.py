"""Milestone 2 & 3: Package and deploy Lambda workloads and API Gateway HTTP API."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"
PROFILE = "ai-discovery-dev"
ACCOUNT_ID = "028231499426"


def _zip_single_file(file_path: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(file_path, arcname=file_path.name)
    return buf.getvalue()


def _upsert_lambda(
    lam_client,
    *,
    name: str,
    role_arn: str,
    handler: str,
    zip_bytes: bytes,
) -> str:
    try:
        resp = lam_client.get_function(FunctionName=name)
        lam_client.update_function_code(FunctionName=name, ZipFile=zip_bytes)
        waiter = lam_client.get_waiter("function_updated_v2")
        waiter.wait(FunctionName=name)
        print(f"Updated Lambda: {name}")
        return resp["Configuration"]["FunctionArn"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        resp = lam_client.create_function(
            FunctionName=name,
            Runtime="python3.12",
            Role=role_arn,
            Handler=handler,
            Code={"ZipFile": zip_bytes},
            Timeout=15,
            MemorySize=256,
            Publish=True,
        )
        waiter = lam_client.get_waiter("function_active_v2")
        waiter.wait(FunctionName=name)
        print(f"Created Lambda: {name}")
        return resp["FunctionArn"]


def _ensure_http_api(apigw, lam_client, chatbot_arn: str, agent_arn: str) -> str:
    apis = apigw.get_apis().get("Items", [])
    existing = next((a for a in apis if a.get("Name") == "ai-sec-lab-api"), None)
    if existing:
        api_id = existing["ApiId"]
        endpoint = existing["ApiEndpoint"]
        print(f"API Gateway exists: {endpoint}")
        return endpoint

    api = apigw.create_api(Name="ai-sec-lab-api", ProtocolType="HTTP")
    api_id = api["ApiId"]
    endpoint = api["ApiEndpoint"]

    for route_key, fn_arn, fn_name in (
        ("POST /chatbot", chatbot_arn, "ai-sec-lab-chatbot"),
        ("POST /agent", agent_arn, "ai-sec-lab-agent"),
    ):
        integ = apigw.create_integration(
            ApiId=api_id,
            IntegrationType="AWS_PROXY",
            IntegrationUri=fn_arn,
            PayloadFormatVersion="2.0",
        )
        apigw.create_route(
            ApiId=api_id,
            RouteKey=route_key,
            Target=f"integrations/{integ['IntegrationId']}",
        )
        try:
            lam_client.add_permission(
                FunctionName=fn_name,
                StatementId=f"apigw-{api_id}-{fn_name}",
                Action="lambda:InvokeFunction",
                Principal="apigateway.amazonaws.com",
                SourceArn=f"arn:aws:execute-api:{REGION}:{ACCOUNT_ID}:{api_id}/*",
            )
        except ClientError:
            pass

    apigw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    print(f"Created API Gateway: {endpoint}")
    return endpoint


def deploy_workloads(profile: str = PROFILE, region: str = REGION) -> dict[str, str]:
    session = boto3.Session(profile_name=profile, region_name=region)
    lam = session.client("lambda")
    apigw = session.client("apigatewayv2")
    base = Path(__file__).parent / "lambdas"

    chatbot_arn = _upsert_lambda(
        lam,
        name="ai-sec-lab-chatbot",
        role_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/ai-sec-lab-chatbot-role",
        handler="chatbot_handler.lambda_handler",
        zip_bytes=_zip_single_file(base / "chatbot_handler.py"),
    )
    tool_arn = _upsert_lambda(
        lam,
        name="ai-sec-lab-tool-runner",
        role_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/ai-sec-lab-tool-role",
        handler="tool_runner_handler.lambda_handler",
        zip_bytes=_zip_single_file(base / "tool_runner_handler.py"),
    )
    agent_arn = _upsert_lambda(
        lam,
        name="ai-sec-lab-agent",
        role_arn=f"arn:aws:iam::{ACCOUNT_ID}:role/ai-sec-lab-agent-role",
        handler="agent_handler.lambda_handler",
        zip_bytes=_zip_single_file(base / "agent_handler.py"),
    )
    endpoint = _ensure_http_api(apigw, lam, chatbot_arn, agent_arn)
    return {
        "chatbot_arn": chatbot_arn,
        "tool_arn": tool_arn,
        "agent_arn": agent_arn,
        "api_endpoint": endpoint,
    }


if __name__ == "__main__":
    print(json.dumps(deploy_workloads(), indent=2))
