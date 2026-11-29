"""Synthetic AWS configuration data for mock/demo mode."""

from __future__ import annotations

from datetime import datetime, timedelta

from cloud_audit.models import (
    CloudTrailConfig,
    IAMAccessKey,
    IAMPolicy,
    IAMPolicyStatement,
    IAMUser,
    S3BucketConfig,
    SecurityGroup,
    SecurityGroupRule,
)


def _days_ago(days: int) -> datetime:
    return datetime.utcnow() - timedelta(days=days)


def get_mock_iam_users() -> list[IAMUser]:
    """Return synthetic IAM users with various security issues."""
    return [
        # Root account with access keys -- critical finding
        IAMUser(
            username="root",
            user_id="AIDA000000000000ROOT",
            arn="arn:aws:iam::123456789012:root",
            has_console_access=True,
            has_mfa=False,
            access_keys=[
                IAMAccessKey(
                    key_id="AKIA00000000ROOT0001",
                    status="Active",
                    created_date=_days_ago(365),
                    last_used=_days_ago(2),
                ),
            ],
            is_root=True,
            last_activity=_days_ago(1),
        ),
        # Admin user without MFA
        IAMUser(
            username="admin-user",
            user_id="AIDA00000000ADMIN001",
            arn="arn:aws:iam::123456789012:user/admin-user",
            has_console_access=True,
            has_mfa=False,
            access_keys=[
                IAMAccessKey(
                    key_id="AKIA0000000ADMIN0001",
                    status="Active",
                    created_date=_days_ago(180),
                    last_used=_days_ago(1),
                ),
            ],
            attached_policies=["arn:aws:iam::aws:policy/AdministratorAccess"],
            groups=[],
            last_activity=_days_ago(1),
        ),
        # User with old unused access key
        IAMUser(
            username="old-service-account",
            user_id="AIDA000000000SVC0001",
            arn="arn:aws:iam::123456789012:user/old-service-account",
            has_console_access=False,
            has_mfa=False,
            access_keys=[
                IAMAccessKey(
                    key_id="AKIA00000000SVC00001",
                    status="Active",
                    created_date=_days_ago(400),
                    last_used=_days_ago(120),
                ),
            ],
            attached_policies=["arn:aws:iam::123456789012:policy/S3ReadOnly"],
            groups=[],
            last_activity=_days_ago(120),
        ),
        # User with policies attached directly (not via group)
        IAMUser(
            username="developer-jane",
            user_id="AIDA000000000DEV0001",
            arn="arn:aws:iam::123456789012:user/developer-jane",
            has_console_access=True,
            has_mfa=True,
            access_keys=[
                IAMAccessKey(
                    key_id="AKIA0000000DEV000001",
                    status="Active",
                    created_date=_days_ago(60),
                    last_used=_days_ago(1),
                ),
            ],
            attached_policies=[
                "arn:aws:iam::aws:policy/AmazonEC2FullAccess",
                "arn:aws:iam::aws:policy/AmazonS3FullAccess",
            ],
            groups=["developers"],
            last_activity=_days_ago(1),
        ),
        # Well-configured user (no findings expected)
        IAMUser(
            username="secure-user",
            user_id="AIDA00000000SEC00001",
            arn="arn:aws:iam::123456789012:user/secure-user",
            has_console_access=True,
            has_mfa=True,
            access_keys=[
                IAMAccessKey(
                    key_id="AKIA0000000SEC000001",
                    status="Active",
                    created_date=_days_ago(30),
                    last_used=_days_ago(1),
                ),
            ],
            attached_policies=[],
            groups=["developers", "read-only"],
            last_activity=_days_ago(1),
        ),
        # Console user without MFA
        IAMUser(
            username="contractor-bob",
            user_id="AIDA000000000CON0001",
            arn="arn:aws:iam::123456789012:user/contractor-bob",
            has_console_access=True,
            has_mfa=False,
            access_keys=[],
            attached_policies=[],
            groups=["contractors"],
            last_activity=_days_ago(5),
        ),
    ]


def get_mock_iam_policies() -> list[IAMPolicy]:
    """Return synthetic IAM policies including overly permissive ones."""
    return [
        # Wildcard admin policy
        IAMPolicy(
            policy_name="AdminAccess-Wildcard",
            policy_id="ANPA000000000ADMIN01",
            arn="arn:aws:iam::123456789012:policy/AdminAccess-Wildcard",
            statement=[
                IAMPolicyStatement(
                    effect="Allow",
                    actions=["*"],
                    resources=["*"],
                ),
            ],
            attached_to_users=["admin-user"],
            attached_to_groups=[],
            attached_to_roles=[],
        ),
        # Overly permissive S3 policy
        IAMPolicy(
            policy_name="S3-Full-Access-Custom",
            policy_id="ANPA000000000S3FUL01",
            arn="arn:aws:iam::123456789012:policy/S3-Full-Access-Custom",
            statement=[
                IAMPolicyStatement(
                    effect="Allow",
                    actions=["s3:*"],
                    resources=["*"],
                ),
            ],
            attached_to_users=["developer-jane"],
            attached_to_groups=[],
            attached_to_roles=[],
        ),
        # Reasonable read-only policy
        IAMPolicy(
            policy_name="S3ReadOnly",
            policy_id="ANPA0000000000S3RO01",
            arn="arn:aws:iam::123456789012:policy/S3ReadOnly",
            statement=[
                IAMPolicyStatement(
                    effect="Allow",
                    actions=["s3:GetObject", "s3:ListBucket"],
                    resources=["arn:aws:s3:::company-data/*"],
                ),
            ],
            attached_to_users=["old-service-account"],
            attached_to_groups=["read-only"],
            attached_to_roles=[],
        ),
        # EC2 policy attached directly to user
        IAMPolicy(
            policy_name="EC2-Management",
            policy_id="ANPA0000000000EC2M01",
            arn="arn:aws:iam::123456789012:policy/EC2-Management",
            statement=[
                IAMPolicyStatement(
                    effect="Allow",
                    actions=[
                        "ec2:DescribeInstances",
                        "ec2:StartInstances",
                        "ec2:StopInstances",
                        "ec2:TerminateInstances",
                    ],
                    resources=["*"],
                ),
            ],
            attached_to_users=["developer-jane"],
            attached_to_groups=[],
            attached_to_roles=["ec2-admin-role"],
        ),
    ]


def get_mock_s3_buckets() -> list[S3BucketConfig]:
    """Return synthetic S3 bucket configs with various security issues."""
    return [
        # Public bucket with no encryption
        S3BucketConfig(
            bucket_name="company-public-website",
            region="us-east-1",
            is_public_policy=True,
            is_public_acl=True,
            encryption_enabled=False,
            versioning_enabled=False,
            logging_enabled=False,
            block_public_access=False,
            tags={"Environment": "production", "DataClassification": "public"},
        ),
        # Sensitive data bucket with public policy
        S3BucketConfig(
            bucket_name="customer-data-backup",
            region="us-east-1",
            is_public_policy=True,
            is_public_acl=False,
            encryption_enabled=True,
            encryption_type="AES256",
            versioning_enabled=True,
            logging_enabled=False,
            block_public_access=False,
            tags={"Environment": "production", "DataClassification": "confidential"},
        ),
        # Missing versioning and logging
        S3BucketConfig(
            bucket_name="application-logs",
            region="us-west-2",
            is_public_policy=False,
            is_public_acl=False,
            encryption_enabled=True,
            encryption_type="aws:kms",
            versioning_enabled=False,
            logging_enabled=False,
            block_public_access=True,
            tags={"Environment": "production"},
        ),
        # Well-configured bucket
        S3BucketConfig(
            bucket_name="secure-artifacts",
            region="us-east-1",
            is_public_policy=False,
            is_public_acl=False,
            encryption_enabled=True,
            encryption_type="aws:kms",
            versioning_enabled=True,
            logging_enabled=True,
            logging_target="access-logs-bucket",
            block_public_access=True,
            tags={"Environment": "production", "DataClassification": "internal"},
        ),
        # CloudTrail bucket without logging
        S3BucketConfig(
            bucket_name="cloudtrail-logs-bucket",
            region="us-east-1",
            is_public_policy=False,
            is_public_acl=False,
            encryption_enabled=False,
            versioning_enabled=True,
            logging_enabled=False,
            block_public_access=True,
            tags={"Purpose": "cloudtrail"},
        ),
    ]


def get_mock_security_groups() -> list[SecurityGroup]:
    """Return synthetic security groups with various security issues."""
    return [
        # SSH open to the world
        SecurityGroup(
            group_id="sg-0a1b2c3d4e5f00001",
            group_name="web-server-sg",
            description="Security group for web servers",
            vpc_id="vpc-0a1b2c3d4e5f00001",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=22,
                    to_port=22,
                    cidr="0.0.0.0/0",
                    description="SSH from anywhere",
                ),
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=80,
                    to_port=80,
                    cidr="0.0.0.0/0",
                    description="HTTP",
                ),
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=443,
                    to_port=443,
                    cidr="0.0.0.0/0",
                    description="HTTPS",
                ),
            ],
            outbound_rules=[
                SecurityGroupRule(
                    protocol="-1",
                    from_port=0,
                    to_port=65535,
                    cidr="0.0.0.0/0",
                    direction="outbound",
                ),
            ],
            attached_instances=["i-0a1b2c3d4e5f00001"],
            tags={"Name": "web-server-sg", "Environment": "production"},
        ),
        # RDP open to the world
        SecurityGroup(
            group_id="sg-0a1b2c3d4e5f00002",
            group_name="windows-server-sg",
            description="Security group for Windows servers",
            vpc_id="vpc-0a1b2c3d4e5f00001",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=3389,
                    to_port=3389,
                    cidr="0.0.0.0/0",
                    description="RDP from anywhere",
                ),
            ],
            outbound_rules=[
                SecurityGroupRule(
                    protocol="-1",
                    from_port=0,
                    to_port=65535,
                    cidr="0.0.0.0/0",
                    direction="outbound",
                ),
            ],
            attached_instances=["i-0a1b2c3d4e5f00002"],
            tags={"Name": "windows-server-sg", "Environment": "production"},
        ),
        # Database ports open with broad CIDR
        SecurityGroup(
            group_id="sg-0a1b2c3d4e5f00003",
            group_name="database-sg",
            description="Security group for databases",
            vpc_id="vpc-0a1b2c3d4e5f00001",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=3306,
                    to_port=3306,
                    cidr="10.0.0.0/8",
                    description="MySQL from internal",
                ),
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=5432,
                    to_port=5432,
                    cidr="0.0.0.0/0",
                    description="PostgreSQL from anywhere",
                ),
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=1433,
                    to_port=1433,
                    cidr="0.0.0.0/0",
                    description="MSSQL from anywhere",
                ),
            ],
            outbound_rules=[],
            attached_instances=["i-0a1b2c3d4e5f00003"],
            tags={"Name": "database-sg", "Environment": "production"},
        ),
        # Unused security group
        SecurityGroup(
            group_id="sg-0a1b2c3d4e5f00004",
            group_name="old-test-sg",
            description="Old test security group",
            vpc_id="vpc-0a1b2c3d4e5f00001",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=0,
                    to_port=65535,
                    cidr="0.0.0.0/0",
                    description="All traffic",
                ),
            ],
            outbound_rules=[],
            attached_instances=[],
            tags={"Name": "old-test-sg"},
        ),
        # Well-configured security group
        SecurityGroup(
            group_id="sg-0a1b2c3d4e5f00005",
            group_name="internal-app-sg",
            description="Security group for internal applications",
            vpc_id="vpc-0a1b2c3d4e5f00001",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=8080,
                    to_port=8080,
                    cidr="10.0.1.0/24",
                    description="App traffic from app subnet",
                ),
            ],
            outbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=443,
                    to_port=443,
                    cidr="0.0.0.0/0",
                    direction="outbound",
                ),
            ],
            attached_instances=["i-0a1b2c3d4e5f00005"],
            tags={"Name": "internal-app-sg", "Environment": "production"},
        ),
    ]


def get_mock_cloudtrail_configs() -> list[CloudTrailConfig]:
    """Return synthetic CloudTrail configurations."""
    return [
        # Poorly configured trail
        CloudTrailConfig(
            trail_name="default-trail",
            is_multi_region=False,
            is_logging=True,
            log_file_validation=False,
            s3_bucket_name="cloudtrail-logs-bucket",
            s3_bucket_logging=False,
            cloudwatch_log_group=None,
            kms_key_id=None,
            is_organization_trail=False,
            include_global_service_events=False,
            has_event_selectors=False,
        ),
        # Well-configured trail
        CloudTrailConfig(
            trail_name="organization-trail",
            is_multi_region=True,
            is_logging=True,
            log_file_validation=True,
            s3_bucket_name="secure-cloudtrail-bucket",
            s3_bucket_logging=True,
            cloudwatch_log_group="arn:aws:logs:us-east-1:123456789012:log-group:CloudTrail",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/12345678-abcd-1234",
            is_organization_trail=True,
            include_global_service_events=True,
            has_event_selectors=True,
        ),
    ]
