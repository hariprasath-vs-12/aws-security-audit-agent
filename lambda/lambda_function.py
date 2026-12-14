import os, json, urllib.request
import boto3
from datetime import datetime, timezone

REGION = os.environ.get("AWS_REGION", "ap-south-2")
TOPIC_ARN = os.environ["TOPIC_ARN"]
MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
PARAM = os.environ.get("KEY_PARAM", "/secaudit/gemini-api-key")

s3 = boto3.client("s3")
ec2 = boto3.client("ec2", region_name=REGION)
iam = boto3.client("iam")
sns = boto3.client("sns", region_name=REGION)
ssm = boto3.client("ssm", region_name=REGION)


def check_s3():
    out = []
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            if not all(cfg.values()):
                out.append(f"S3 bucket '{name}' does not block all public access")
        except Exception:
            out.append(f"S3 bucket '{name}' has no public access block")
    return out


def check_sg():
    out = []
    for sg in ec2.describe_security_groups()["SecurityGroups"]:
        for p in sg["IpPermissions"]:
            for r in p.get("IpRanges", []):
                if r.get("CidrIp") == "0.0.0.0/0":
                    port = p.get("FromPort", "all")
                    out.append(f"SG {sg['GroupId']} ({sg['GroupName']}) open to world on port {port}")
    return out


def check_iam():
    out = []
    for u in iam.list_users()["Users"]:
        name = u["UserName"]
        if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
            out.append(f"IAM user '{name}' has no MFA")
        for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
            age = (datetime.now(timezone.utc) - k["CreateDate"]).days
            if k["Status"] == "Active" and age > 90:
                out.append(f"IAM user '{name}' has an active access key older than 90 days")
    return out

def check_ebs():
    out = []
    for v in ec2.describe_volumes()["Volumes"]:
        if not v["Encrypted"]:
            out.append(f"EBS volume {v['VolumeId']} is not encrypted")
    return out


def ask_gemini(findings):
    key = ssm.get_parameter(Name=PARAM, WithDecryption=True)["Parameter"]["Value"]
    prompt = (
        "You are an AWS security auditor. Below are findings from a scan.\n"
        "Give: 1) short summary, 2) risk level (High/Medium/Low) per finding, "
        "3) simple fix steps. Keep it short and clear.\n\nFindings:\n"
        + "\n".join(f"- {f}" for f in findings)
    )
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode()
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent",
        data=body,
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        data = json.loads(r.read())
    return data["candidates"][0]["content"]["parts"][0]["text"]


def lambda_handler(event, context):
    findings = check_s3() + check_sg() + check_iam() + check_ebs()
    if not findings:
        report = "No findings. All checks passed."
    else:
        findings = findings[:50]  # keep the prompt small
        try:
            report = ask_gemini(findings)
        except Exception as e:
            report = "AI summary failed: " + str(e) + "\n\nRaw findings:\n" + "\n".join(findings)
    sns.publish(TopicArn=TOPIC_ARN, Subject="AWS Security Audit Report", Message=report)
    return {"findings": len(findings)}
