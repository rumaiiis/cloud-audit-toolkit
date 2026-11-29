"""Tests for S3 auditor."""

from __future__ import annotations

from cloud_audit.models import S3BucketConfig, Severity
from cloud_audit.s3_auditor import S3Auditor


class TestS3Auditor:
    def test_audit_returns_result(
        self,
        mock_s3_buckets: list[S3BucketConfig],
    ) -> None:
        auditor = S3Auditor(buckets=mock_s3_buckets)
        result = auditor.audit()
        assert result.module_name == "S3 Auditor"
        assert result.checks_performed == 5

    def test_public_policy_detected(
        self,
        mock_s3_buckets: list[S3BucketConfig],
    ) -> None:
        auditor = S3Auditor(buckets=mock_s3_buckets)
        findings = auditor.check_public_policies()
        assert len(findings) >= 1
        assert all(f.finding_id == "S3-001" for f in findings)

    def test_public_acl_detected(
        self,
        mock_s3_buckets: list[S3BucketConfig],
    ) -> None:
        auditor = S3Auditor(buckets=mock_s3_buckets)
        findings = auditor.check_public_acls()
        assert len(findings) >= 1

    def test_missing_encryption_detected(
        self,
        mock_s3_buckets: list[S3BucketConfig],
    ) -> None:
        auditor = S3Auditor(buckets=mock_s3_buckets)
        findings = auditor.check_encryption()
        assert len(findings) >= 1
        assert all(f.severity == Severity.MEDIUM for f in findings)

    def test_missing_versioning_detected(
        self,
        mock_s3_buckets: list[S3BucketConfig],
    ) -> None:
        auditor = S3Auditor(buckets=mock_s3_buckets)
        findings = auditor.check_versioning()
        assert len(findings) >= 1

    def test_missing_logging_detected(
        self,
        mock_s3_buckets: list[S3BucketConfig],
    ) -> None:
        auditor = S3Auditor(buckets=mock_s3_buckets)
        findings = auditor.check_logging()
        assert len(findings) >= 1

    def test_sensitive_bucket_critical_severity(self) -> None:
        bucket = S3BucketConfig(
            bucket_name="sensitive-data",
            is_public_policy=True,
            tags={"DataClassification": "confidential"},
        )
        auditor = S3Auditor(buckets=[bucket])
        findings = auditor.check_public_policies()
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_non_sensitive_bucket_high_severity(self) -> None:
        bucket = S3BucketConfig(
            bucket_name="public-site",
            is_public_policy=True,
            tags={"DataClassification": "public"},
        )
        auditor = S3Auditor(buckets=[bucket])
        findings = auditor.check_public_policies()
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_no_findings_for_secure_bucket(self) -> None:
        bucket = S3BucketConfig(
            bucket_name="secure-bucket",
            is_public_policy=False,
            is_public_acl=False,
            encryption_enabled=True,
            encryption_type="aws:kms",
            versioning_enabled=True,
            logging_enabled=True,
            block_public_access=True,
        )
        auditor = S3Auditor(buckets=[bucket])
        result = auditor.audit()
        assert len(result.findings) == 0
