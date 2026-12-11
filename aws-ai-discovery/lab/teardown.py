"""Teardown script to cleanly delete all ai-sec-lab-* AWS resources."""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError

REGION = "ap-south-1"
PROFILE = "ai-discovery-dev"
ACCOUNT_ID = "028231499426"
BUCKET_NAME = f"ai-sec-lab-docs-{ACCOUNT_ID}-{REGION}"


def teardown_all(profile: str = PROFILE, region: str = REGION) -> None:
    session = boto3.Session(profile_name=profile, region_name=region)
    lam = session.client("lambda")
    apigw = session.client("apigatewayv2")
    ddb = session.client("dynamodb")
    s3 = session.client("s3")
    sqs = session.client("sqs")
    logs = session.client("logs")
    iam = session.client("iam")

    for fn in ("ai-sec-lab-chatbot", "ai-sec-lab-agent", "ai-sec-lab-tool-runner"):
        try:
            lam.delete_function(FunctionName=fn)
            print(f"Deleted Lambda: {fn}")
        except ClientError:
            pass

    for api in apigw.get_apis().get("Items", []):
        if api.get("Name") == "ai-sec-lab-api":
            apigw.delete_api(ApiId=api["ApiId"])
            print(f"Deleted API Gateway: {api['ApiId']}")

    for t in (
        "ai-sec-lab-customers",
        "ai-sec-lab-orders",
        "ai-sec-lab-tickets",
        "ai-sec-lab-refunds",
        "ai-sec-lab-agent-memory",
    ):
        try:
            ddb.delete_table(TableName=t)
            print(f"Deleted DynamoDB table: {t}")
        except ClientError:
            pass

    try:
        objs = s3.list_objects_v2(Bucket=BUCKET_NAME).get("Contents", [])
        if objs:
            s3.delete_objects(
                Bucket=BUCKET_NAME,
                Delete={"Objects": [{"Key": o["Key"]} for o in objs]},
            )
        s3.delete_bucket(Bucket=BUCKET_NAME)
        print(f"Deleted S3 bucket: {BUCKET_NAME}")
    except ClientError:
        pass

    try:
        qurl = sqs.get_queue_url(QueueName="ai-sec-lab-agent-queue")["QueueUrl"]
        sqs.delete_queue(QueueUrl=qurl)
        print("Deleted SQS queue: ai-sec-lab-agent-queue")
    except ClientError:
        pass

    for lg in (
        "/aws/lambda/ai-sec-lab-chatbot",
        "/aws/lambda/ai-sec-lab-agent",
        "/aws/lambda/ai-sec-lab-tool-runner",
        "/aws/apigateway/ai-sec-lab-api",
    ):
        try:
            logs.delete_log_group(logGroupName=lg)
            print(f"Deleted log group: {lg}")
        except ClientError:
            pass

    for role in (
        "ai-sec-lab-chatbot-role",
        "ai-sec-lab-agent-role",
        "ai-sec-lab-tool-role",
        "ai-sec-lab-runner-role",
    ):
        try:
            iam.delete_role_policy(RoleName=role, PolicyName=f"{role}-policy")
        except ClientError:
            pass
        try:
            iam.delete_role(RoleName=role)
            print(f"Deleted IAM role: {role}")
        except ClientError:
            pass


if __name__ == "__main__":
    teardown_all()
