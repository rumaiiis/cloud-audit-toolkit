"""Tests for CloudTrail auditor."""

from __future__ import annotations

from cloud_audit.cloudtrail_auditor import CloudTrailAuditor
from cloud_audit.models import CloudTrailConfig, Severity


class TestCloudTrailAuditor:
    def test_audit_returns_result(
        self,
        mock_cloudtrail_configs: list[CloudTrailConfig],
    ) -> None:
        auditor = CloudTrailAuditor(trails=mock_cloudtrail_configs)
        result = auditor.audit()
        assert result.module_name == "CloudTrail Auditor"
        assert result.checks_performed == 6

    def test_non_multiregion_detected(
        self,
        mock_cloudtrail_configs: list[CloudTrailConfig],
    ) -> None:
        auditor = CloudTrailAuditor(trails=mock_cloudtrail_configs)
        findings = auditor.check_multi_region()
        # One trail is multi-region, so this should pass if any trail is multi-region
        # The mock data has one multi-region trail, so no findings expected
        # Actually the check only flags when NO trail is multi-region
        # Since we have one multi-region trail, this should return empty
        assert len(findings) == 0

    def test_all_non_multiregion_flagged(self) -> None:
        trails = [
            CloudTrailConfig(
                trail_name="single-region",
                is_multi_region=False,
                is_logging=True,
            ),
        ]
        auditor = CloudTrailAuditor(trails=trails)
        findings = auditor.check_multi_region()
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_log_validation_missing(
        self,
        mock_cloudtrail_configs: list[CloudTrailConfig],
    ) -> None:
        auditor = CloudTrailAuditor(trails=mock_cloudtrail_configs)
        findings = auditor.check_log_file_validation()
        assert len(findings) >= 1
        assert all(f.finding_id == "CT-002" for f in findings)

    def test_s3_logging_missing(
        self,
        mock_cloudtrail_configs: list[CloudTrailConfig],
    ) -> None:
        auditor = CloudTrailAuditor(trails=mock_cloudtrail_configs)
        findings = auditor.check_s3_bucket_logging()
        assert len(findings) >= 1

    def test_cloudwatch_missing(
        self,
        mock_cloudtrail_configs: list[CloudTrailConfig],
    ) -> None:
        auditor = CloudTrailAuditor(trails=mock_cloudtrail_configs)
        findings = auditor.check_cloudwatch_integration()
        assert len(findings) >= 1

    def test_encryption_missing(
        self,
        mock_cloudtrail_configs: list[CloudTrailConfig],
    ) -> None:
        auditor = CloudTrailAuditor(trails=mock_cloudtrail_configs)
        findings = auditor.check_encryption()
        assert len(findings) >= 1

    def test_no_findings_for_well_configured_trail(self) -> None:
        trail = CloudTrailConfig(
            trail_name="perfect-trail",
            is_multi_region=True,
            is_logging=True,
            log_file_validation=True,
            s3_bucket_name="trail-bucket",
            s3_bucket_logging=True,
            cloudwatch_log_group="arn:aws:logs:us-east-1:123:log-group:ct",
            kms_key_id="arn:aws:kms:us-east-1:123:key/abc",
        )
        auditor = CloudTrailAuditor(trails=[trail])
        result = auditor.audit()
        assert len(result.findings) == 0
