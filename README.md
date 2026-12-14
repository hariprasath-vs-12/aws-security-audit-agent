# AWS Security Audit Agent

An AI-powered agent that scans an AWS account for common security issues
and emails a short report with risk levels and fix steps.

## Architecture
EventBridge Scheduler → Lambda (boto3 scan) → Gemini API → SNS → Email

## What it checks
- S3 buckets without full public access block
- Security groups open to 0.0.0.0/0
- IAM users without MFA
- Active IAM access keys older than 90 days
- Unencrypted EBS volumes

## Tech stack
AWS Lambda, EventBridge Scheduler, SNS, IAM, SSM Parameter Store,
boto3, Gemini API, Python 3.12

## Setup
1. Create a Gemini API key in Google AI Studio.
2. Store it in SSM Parameter Store as `/secaudit/gemini-api-key` (SecureString).
3. Create an SNS topic and confirm your email subscription.
4. Create an IAM role with `SecurityAudit`, basic Lambda execution,
   and permission for `ssm:GetParameter` and `sns:Publish`.
5. Create the Lambda (Python 3.12, timeout 3 min) and paste `lambda/lambda_function.py`.
6. Set environment variables:
   - `TOPIC_ARN`
   - `GEMINI_MODEL` = `gemini-flash-latest`
7. Schedule it with EventBridge Scheduler (daily cron).

## Security notes
- The Lambda role is read-only.
- The API key is stored in SSM, never in code.
- Only findings are sent to the LLM, not keys or secrets.

## Screenshots
See `docs/screenshots/`.

## Future improvements
- Terraform deployment
- Multi-region scanning
- Auto-remediation with approval
- Integration with AWS Security Hub

## Author
Hariprasath VS
