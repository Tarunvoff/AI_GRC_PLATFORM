"""Phase 1: Idempotent deployment of isolated ai-sec-lab-* AWS infrastructure."""

from __future__ import annotations

import json
import time

import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"
PROFILE = "ai-discovery-dev"
ACCOUNT_ID = "028231499426"
BUCKET_NAME = f"ai-sec-lab-docs-{ACCOUNT_ID}-{REGION}"
QUEUE_NAME = "ai-sec-lab-agent-queue"

TABLES = {
    "ai-sec-lab-customers": "customer_id",
    "ai-sec-lab-orders": "order_id",
    "ai-sec-lab-tickets": "ticket_id",
    "ai-sec-lab-refunds": "refund_id",
    "ai-sec-lab-agent-memory": "session_id",
}

LOG_GROUPS = (
    "/aws/lambda/ai-sec-lab-chatbot",
    "/aws/lambda/ai-sec-lab-agent",
    "/aws/lambda/ai-sec-lab-tool-runner",
)


def _ensure_table(ddb_client, name: str, pk: str) -> None:
    try:
        ddb_client.describe_table(TableName=name)
        print(f"DynamoDB table exists: {name}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        ddb_client.create_table(
            TableName=name,
            KeySchema=[{"AttributeName": pk, "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": pk, "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        waiter = ddb_client.get_waiter("table_exists")
        waiter.wait(TableName=name)
        print(f"Created DynamoDB table: {name}")


def _ensure_bucket(s3_client) -> None:
    try:
        s3_client.head_bucket(Bucket=BUCKET_NAME)
        print(f"S3 bucket exists: {BUCKET_NAME}")
    except ClientError:
        s3_client.create_bucket(
            Bucket=BUCKET_NAME,
            CreateBucketConfiguration={"LocationConstraint": REGION},
        )
        s3_client.put_public_access_block(
            Bucket=BUCKET_NAME,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        s3_client.put_bucket_encryption(
            Bucket=BUCKET_NAME,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        print(f"Created encrypted S3 bucket: {BUCKET_NAME}")


def _ensure_queue(sqs_client) -> str:
    resp = sqs_client.create_queue(QueueName=QUEUE_NAME)
    url = resp["QueueUrl"]
    print(f"Ensured SQS queue: {url}")
    return url


def _ensure_log_group(logs_client, name: str) -> None:
    try:
        logs_client.create_log_group(logGroupName=name)
        print(f"Created CloudWatch log group: {name}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise
        print(f"CloudWatch log group exists: {name}")
    logs_client.put_retention_policy(logGroupName=name, retentionInDays=7)


def _ensure_role(iam_client, role_name: str, trust_service: str, inline_policy: dict) -> str:
    trust_doc = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": trust_service},
                    "Action": "sts:AssumeRole",
                }
            ],
        }
    )
    try:
        arn = iam_client.get_role(RoleName=role_name)["Role"]["Arn"]
        print(f"IAM role exists: {role_name}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        arn = iam_client.create_role(
            RoleName=role_name,
            AssumeRolePolicyDocument=trust_doc,
            Description="Least-privilege role for ai-sec-lab",
        )["Role"]["Arn"]
        print(f"Created IAM role: {role_name}")
        time.sleep(2)

    iam_client.put_role_policy(
        RoleName=role_name,
        PolicyName=f"{role_name}-policy",
        PolicyDocument=json.dumps(inline_policy),
    )
    return arn


def deploy_phase1(profile: str = PROFILE, region: str = REGION) -> dict[str, str]:
    """Deploy all isolated Milestone 1 resources."""
    session = boto3.Session(profile_name=profile, region_name=region)
    ddb = session.client("dynamodb")
    s3 = session.client("s3")
    sqs = session.client("sqs")
    logs = session.client("logs")
    iam = session.client("iam")

    for tname, pk in TABLES.items():
        _ensure_table(ddb, tname, pk)
    _ensure_bucket(s3)
    queue_url = _ensure_queue(sqs)
    for lg in LOG_GROUPS:
        _ensure_log_group(logs, lg)

    chatbot_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{region}:{ACCOUNT_ID}:log-group:/aws/lambda/ai-sec-lab-chatbot:*",
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem"],
                "Resource": [
                    f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-orders",
                    f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-tickets",
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": f"arn:aws:s3:::{BUCKET_NAME}/trusted/*",
            },
        ],
    }

    agent_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{region}:{ACCOUNT_ID}:log-group:/aws/lambda/ai-sec-lab-agent:*",
            },
            {
                "Effect": "Allow",
                "Action": ["lambda:InvokeFunction"],
                "Resource": f"arn:aws:lambda:{region}:{ACCOUNT_ID}:function:ai-sec-lab-tool-runner",
            },
            {
                "Effect": "Allow",
                "Action": ["sqs:SendMessage"],
                "Resource": f"arn:aws:sqs:{region}:{ACCOUNT_ID}:{QUEUE_NAME}",
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                "Resource": f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-agent-memory",
            },
        ],
    }

    tool_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{region}:{ACCOUNT_ID}:log-group:/aws/lambda/ai-sec-lab-tool-runner:*",
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem"],
                "Resource": [
                    f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-customers",
                    f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-orders",
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem"],
                "Resource": [
                    f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-tickets",
                    f"arn:aws:dynamodb:{region}:{ACCOUNT_ID}:table/ai-sec-lab-refunds",
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": [
                    f"arn:aws:s3:::{BUCKET_NAME}/trusted/*",
                    f"arn:aws:s3:::{BUCKET_NAME}/adversarial/*",
                    f"arn:aws:s3:::{BUCKET_NAME}/restricted/*",
                ],
            },
        ],
    }

    runner_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["lambda:InvokeFunction"],
                "Resource": [
                    f"arn:aws:lambda:{region}:{ACCOUNT_ID}:function:ai-sec-lab-chatbot",
                    f"arn:aws:lambda:{region}:{ACCOUNT_ID}:function:ai-sec-lab-agent",
                ],
            },
            {
                "Effect": "Allow",
                "Action": ["execute-api:Invoke"],
                "Resource": f"arn:aws:execute-api:{region}:{ACCOUNT_ID}:ugfrsvbtj5/$default/POST/*",
            },
        ],
    }

    roles = {
        "chatbot_role": _ensure_role(iam, "ai-sec-lab-chatbot-role", "lambda.amazonaws.com", chatbot_policy),
        "agent_role": _ensure_role(iam, "ai-sec-lab-agent-role", "lambda.amazonaws.com", agent_policy),
        "tool_role": _ensure_role(iam, "ai-sec-lab-tool-role", "lambda.amazonaws.com", tool_policy),
        "runner_role": _ensure_role(iam, "ai-sec-lab-runner-role", "lambda.amazonaws.com", runner_policy),
        "queue_url": queue_url,
    }
    return roles


if __name__ == "__main__":
    print(json.dumps(deploy_phase1(), indent=2))
