"""Remediation script generator -- outputs fix commands for each finding."""

from __future__ import annotations

from cloud_audit.models import AuditSummary, Finding

REMEDIATION_SCRIPTS: dict[str, str] = {
    "iam-mfa": """# Enable MFA for IAM user
aws iam create-virtual-mfa-device \\
    --virtual-mfa-device-name {resource}_mfa \\
    --outfile /tmp/qr.png \\
    --bootstrap-method QRCodePNG

# After scanning QR code with authenticator app:
aws iam enable-mfa-device \\
    --user-name {resource} \\
    --serial-number arn:aws:iam::{account}:mfa/{resource}_mfa \\
    --authentication-code1 CODE1 \\
    --authentication-code2 CODE2""",

    "iam-root-access-key": """# Delete root account access keys
# WARNING: Verify no applications depend on root keys before removing
aws iam list-access-keys --user-name root
aws iam delete-access-key --user-name root --access-key-id {resource}""",

    "iam-admin-policy": """# Replace overly broad admin policy with scoped permissions
# Step 1: Identify actual permissions needed
aws iam generate-service-last-accessed-details \\
    --arn {resource}

# Step 2: Create a scoped policy based on actual usage
aws iam create-policy \\
    --policy-name {resource_short}-scoped \\
    --policy-document file://scoped-policy.json

# Step 3: Detach the admin policy
aws iam detach-user-policy \\
    --user-name TARGET_USER \\
    --policy-arn {resource}""",

    "iam-unused-credentials": """# Disable unused IAM credentials (inactive > 90 days)
aws iam update-access-key \\
    --user-name {resource} \\
    --access-key-id KEY_ID \\
    --status Inactive

# If confirmed not needed, delete:
# aws iam delete-access-key --user-name {resource} --access-key-id KEY_ID""",

    "iam-wildcard": """# Replace wildcard action policies
# Step 1: Review current policy
aws iam get-policy-version \\
    --policy-arn {resource} \\
    --version-id v1

# Step 2: Generate policy from CloudTrail usage
aws accessanalyzer generate-policy \\
    --policy-generation-details '{{
        "principalArn": "{resource}"
    }}'""",

    "s3-public": """# Block public access on S3 bucket
aws s3api put-public-access-block \\
    --bucket {resource} \\
    --public-access-block-configuration \\
    'BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true'""",

    "s3-no-encryption": """# Enable default encryption on S3 bucket
aws s3api put-bucket-encryption \\
    --bucket {resource} \\
    --server-side-encryption-configuration '{{
        "Rules": [{{
            "ApplyServerSideEncryptionByDefault": {{
                "SSEAlgorithm": "aws:kms",
                "KMSMasterKeyID": "alias/aws/s3"
            }},
            "BucketKeyEnabled": true
        }}]
    }}'""",

    "s3-no-versioning": """# Enable versioning on S3 bucket
aws s3api put-bucket-versioning \\
    --bucket {resource} \\
    --versioning-configuration Status=Enabled""",

    "s3-no-logging": """# Enable access logging on S3 bucket
aws s3api put-bucket-logging \\
    --bucket {resource} \\
    --bucket-logging-status '{{
        "LoggingEnabled": {{
            "TargetBucket": "{resource}-access-logs",
            "TargetPrefix": "logs/"
        }}
    }}'""",

    "sg-unrestricted-ssh": """# Restrict SSH access to known CIDR ranges
# Remove the 0.0.0.0/0 rule
aws ec2 revoke-security-group-ingress \\
    --group-id {resource} \\
    --protocol tcp --port 22 \\
    --cidr 0.0.0.0/0

# Add a scoped rule (replace with your office/VPN CIDR)
aws ec2 authorize-security-group-ingress \\
    --group-id {resource} \\
    --protocol tcp --port 22 \\
    --cidr 198.51.100.0/24 \\
    --description "Office VPN range" """,

    "sg-unrestricted-rdp": """# Restrict RDP access to known CIDR ranges
aws ec2 revoke-security-group-ingress \\
    --group-id {resource} \\
    --protocol tcp --port 3389 \\
    --cidr 0.0.0.0/0

aws ec2 authorize-security-group-ingress \\
    --group-id {resource} \\
    --protocol tcp --port 3389 \\
    --cidr 198.51.100.0/24 \\
    --description "Office VPN range" """,

    "sg-unrestricted-all": """# Remove unrestricted inbound access
aws ec2 revoke-security-group-ingress \\
    --group-id {resource} \\
    --protocol -1 --port -1 \\
    --cidr 0.0.0.0/0

# Add specific rules for required traffic only
# Example: allow HTTPS from known range
aws ec2 authorize-security-group-ingress \\
    --group-id {resource} \\
    --protocol tcp --port 443 \\
    --cidr 198.51.100.0/24""",

    "cloudtrail-multiregion": """# Enable multi-region logging for CloudTrail
aws cloudtrail update-trail \\
    --name {resource} \\
    --is-multi-region-trail""",

    "cloudtrail-validation": """# Enable log file validation for CloudTrail
aws cloudtrail update-trail \\
    --name {resource} \\
    --enable-log-file-validation""",

    "cloudtrail-cloudwatch": """# Integrate CloudTrail with CloudWatch Logs
aws cloudtrail update-trail \\
    --name {resource} \\
    --cloud-watch-logs-log-group-arn arn:aws:logs:us-east-1:{account}:log-group:CloudTrail/DefaultLogGroup:* \\
    --cloud-watch-logs-role-arn arn:aws:iam::{account}:role/CloudTrail_CloudWatchLogs_Role""",

    "cloudtrail-encryption": """# Enable SSE-KMS encryption for CloudTrail logs
aws cloudtrail update-trail \\
    --name {resource} \\
    --kms-key-id arn:aws:kms:us-east-1:{account}:alias/cloudtrail-key""",
}


def _match_finding(finding_id: str) -> str | None:
    fid = finding_id.lower()
    for pattern, _script in REMEDIATION_SCRIPTS.items():
        if pattern in fid:
            return pattern
    return None


def generate_remediation_script(
    finding: Finding,
    account_id: str = "123456789012",
) -> str | None:
    pattern = _match_finding(finding.finding_id)
    if not pattern:
        return None

    template = REMEDIATION_SCRIPTS[pattern]
    resource_short = finding.resource.split("/")[-1] if "/" in finding.resource else finding.resource
    return template.format(
        resource=finding.resource,
        resource_short=resource_short,
        account=account_id,
    )


def generate_all_scripts(
    summary: AuditSummary,
) -> list[tuple[Finding, str]]:
    results: list[tuple[Finding, str]] = []
    for finding in summary.all_findings:
        script = generate_remediation_script(finding, summary.account_id)
        if script:
            results.append((finding, script))
    return results


def export_remediation_scripts(
    summary: AuditSummary,
    output_path: str,
) -> str:
    scripts = generate_all_scripts(summary)
    lines = [
        "#!/bin/bash",
        "# Cloud Audit Toolkit - Auto-generated Remediation Scripts",
        f"# Account: {summary.account_id}",
        f"# Region: {summary.region}",
        f"# Total fixes: {len(scripts)}",
        "#",
        "# WARNING: Review each command before executing.",
        "# Replace placeholder values (KEY_ID, CODE1, etc.) with actual values.",
        "",
        'set -euo pipefail',
        "",
    ]

    for finding, script in scripts:
        lines.append(f"# {'=' * 60}")
        lines.append(f"# [{finding.severity.value}] {finding.title}")
        lines.append(f"# Finding: {finding.finding_id}")
        lines.append(f"# Resource: {finding.resource}")
        lines.append(f"# {'=' * 60}")
        lines.append("")
        lines.append(script)
        lines.append("")

    content = "\n".join(lines)

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)

    return content
