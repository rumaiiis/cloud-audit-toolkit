"""Data models for cloud audit findings and configurations."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class Severity(Enum):
    """Finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class AuditCategory(Enum):
    """Categories of audit checks."""

    IAM = "IAM"
    S3 = "S3"
    SECURITY_GROUP = "Security Group"
    CLOUDTRAIL = "CloudTrail"
    GENERAL = "General"


@dataclass
class CISControl:
    """CIS AWS Foundations Benchmark control reference."""

    control_id: str
    title: str
    description: str
    section: str
    profile_level: int = 1

    @property
    def full_id(self) -> str:
        return f"CIS {self.control_id}"


@dataclass
class Finding:
    """A single audit finding."""

    finding_id: str
    title: str
    description: str
    severity: Severity
    category: AuditCategory
    resource: str
    remediation: str
    cis_controls: list[CISControl] = field(default_factory=list)
    metadata: dict[str, str] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=datetime.utcnow)

    @property
    def cis_control_ids(self) -> list[str]:
        return [c.control_id for c in self.cis_controls]


@dataclass
class AuditResult:
    """Result from a single audit module."""

    module_name: str
    category: AuditCategory
    findings: list[Finding] = field(default_factory=list)
    checks_performed: int = 0
    checks_passed: int = 0
    duration_seconds: float = 0.0

    @property
    def checks_failed(self) -> int:
        return self.checks_performed - self.checks_passed


@dataclass
class AuditSummary:
    """Summary of all audit results."""

    results: list[AuditResult] = field(default_factory=list)
    start_time: datetime = field(default_factory=datetime.utcnow)
    end_time: Optional[datetime] = None
    account_id: str = "123456789012"
    region: str = "us-east-1"
    mock_mode: bool = True

    @property
    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.results)

    @property
    def findings_by_severity(self) -> dict[Severity, list[Finding]]:
        result: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for audit_result in self.results:
            for finding in audit_result.findings:
                result[finding.severity].append(finding)
        return result

    @property
    def all_findings(self) -> list[Finding]:
        findings: list[Finding] = []
        for audit_result in self.results:
            findings.extend(audit_result.findings)
        return findings

    @property
    def total_checks(self) -> int:
        return sum(r.checks_performed for r in self.results)

    @property
    def total_passed(self) -> int:
        return sum(r.checks_passed for r in self.results)


@dataclass
class IAMUser:
    """IAM user configuration."""

    username: str
    user_id: str
    arn: str
    has_console_access: bool = False
    has_mfa: bool = False
    access_keys: list[IAMAccessKey] = field(default_factory=list)
    attached_policies: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)
    is_root: bool = False
    last_activity: Optional[datetime] = None


@dataclass
class IAMAccessKey:
    """IAM access key details."""

    key_id: str
    status: str = "Active"
    created_date: Optional[datetime] = None
    last_used: Optional[datetime] = None


@dataclass
class IAMPolicy:
    """IAM policy configuration."""

    policy_name: str
    policy_id: str
    arn: str
    statement: list[IAMPolicyStatement] = field(default_factory=list)
    attached_to_users: list[str] = field(default_factory=list)
    attached_to_groups: list[str] = field(default_factory=list)
    attached_to_roles: list[str] = field(default_factory=list)


@dataclass
class IAMPolicyStatement:
    """IAM policy statement."""

    effect: str
    actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    conditions: dict[str, str] = field(default_factory=dict)


@dataclass
class S3BucketConfig:
    """S3 bucket configuration."""

    bucket_name: str
    region: str = "us-east-1"
    is_public_policy: bool = False
    is_public_acl: bool = False
    encryption_enabled: bool = True
    encryption_type: Optional[str] = None
    versioning_enabled: bool = False
    logging_enabled: bool = False
    logging_target: Optional[str] = None
    block_public_access: bool = True
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class SecurityGroupRule:
    """A single security group rule."""

    protocol: str
    from_port: int
    to_port: int
    cidr: str
    description: str = ""
    direction: str = "inbound"


@dataclass
class SecurityGroup:
    """Security group configuration."""

    group_id: str
    group_name: str
    description: str
    vpc_id: str
    inbound_rules: list[SecurityGroupRule] = field(default_factory=list)
    outbound_rules: list[SecurityGroupRule] = field(default_factory=list)
    attached_instances: list[str] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)


@dataclass
class CloudTrailConfig:
    """CloudTrail configuration."""

    trail_name: str
    is_multi_region: bool = False
    is_logging: bool = True
    log_file_validation: bool = False
    s3_bucket_name: str = ""
    s3_bucket_logging: bool = False
    cloudwatch_log_group: Optional[str] = None
    kms_key_id: Optional[str] = None
    is_organization_trail: bool = False
    include_global_service_events: bool = True
    has_event_selectors: bool = False
