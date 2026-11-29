"""Shared test fixtures for cloud audit toolkit tests."""

from __future__ import annotations

import pytest

from cloud_audit.mock_data import (
    get_mock_cloudtrail_configs,
    get_mock_iam_policies,
    get_mock_iam_users,
    get_mock_s3_buckets,
    get_mock_security_groups,
)
from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    AuditSummary,
    CloudTrailConfig,
    Finding,
    IAMAccessKey,
    IAMPolicy,
    IAMPolicyStatement,
    IAMUser,
    S3BucketConfig,
    SecurityGroup,
    SecurityGroupRule,
    Severity,
)


@pytest.fixture
def mock_iam_users() -> list[IAMUser]:
    return get_mock_iam_users()


@pytest.fixture
def mock_iam_policies() -> list[IAMPolicy]:
    return get_mock_iam_policies()


@pytest.fixture
def mock_s3_buckets() -> list[S3BucketConfig]:
    return get_mock_s3_buckets()


@pytest.fixture
def mock_security_groups() -> list[SecurityGroup]:
    return get_mock_security_groups()


@pytest.fixture
def mock_cloudtrail_configs() -> list[CloudTrailConfig]:
    return get_mock_cloudtrail_configs()


@pytest.fixture
def sample_finding() -> Finding:
    return Finding(
        finding_id="TEST-001",
        title="Test Finding",
        description="A test finding for unit tests.",
        severity=Severity.HIGH,
        category=AuditCategory.GENERAL,
        resource="test-resource",
        remediation="Fix the test issue.",
    )


@pytest.fixture
def sample_audit_result(sample_finding: Finding) -> AuditResult:
    return AuditResult(
        module_name="Test Module",
        category=AuditCategory.GENERAL,
        findings=[sample_finding],
        checks_performed=5,
        checks_passed=4,
    )


@pytest.fixture
def sample_audit_summary(sample_audit_result: AuditResult) -> AuditSummary:
    return AuditSummary(
        results=[sample_audit_result],
        account_id="123456789012",
        region="us-east-1",
        mock_mode=True,
    )


@pytest.fixture
def full_audit_summary() -> AuditSummary:
    """Run a full mock audit and return the enriched summary."""
    from cloud_audit.cis_mapper import CISMapper
    from cloud_audit.cloudtrail_auditor import CloudTrailAuditor
    from cloud_audit.iam_auditor import IAMAuditor
    from cloud_audit.s3_auditor import S3Auditor
    from cloud_audit.sg_auditor import SGAuditor

    summary = AuditSummary(mock_mode=True)

    iam = IAMAuditor(users=get_mock_iam_users(), policies=get_mock_iam_policies())
    summary.results.append(iam.audit())

    s3 = S3Auditor(buckets=get_mock_s3_buckets())
    summary.results.append(s3.audit())

    sg = SGAuditor(security_groups=get_mock_security_groups())
    summary.results.append(sg.audit())

    ct = CloudTrailAuditor(trails=get_mock_cloudtrail_configs())
    summary.results.append(ct.audit())

    mapper = CISMapper()
    mapper.enrich_findings(summary)

    return summary
