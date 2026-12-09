
import boto3

REGION = "ap-south-1"
PROFILE = "ai-discovery-dev"

session = boto3.Session(
    profile_name=PROFILE,
    region_name=REGION
)

sts = session.client("sts")

identity = sts.get_caller_identity()

print("AWS connection successful!")
print("Account:", identity["Account"])
print("Identity:", identity["Arn"])
print("Region:", REGION)
