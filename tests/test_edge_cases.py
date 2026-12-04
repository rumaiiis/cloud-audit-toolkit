"""Edge case tests for audit modules."""

from __future__ import annotations

from cloud_audit.iam_auditor import IAMAuditor
from cloud_audit.s3_auditor import S3Auditor
from cloud_audit.sg_auditor import SGAuditor
from cloud_audit.cloudtrail_auditor import CloudTrailAuditor
from cloud_audit.cis_mapper import CISMapper
from cloud_audit.exporter import AuditExporter
from cloud_audit.models import AuditSummary, Severity


class TestEmptyInputs:
    def test_iam_audit_no_users(self) -> None:
        auditor = IAMAuditor(users=[], policies=[])
        result = auditor.audit()
        assert "IAM" in result.module_name
        assert result.checks_performed >= 0

    def test_s3_audit_no_buckets(self) -> None:
        auditor = S3Auditor(buckets=[])
        result = auditor.audit()
        assert "S3" in result.module_name
        assert len(result.findings) == 0

    def test_sg_audit_no_groups(self) -> None:
        auditor = SGAuditor(security_groups=[])
        result = auditor.audit()
        assert "Security Group" in result.module_name
        assert len(result.findings) == 0

    def test_cloudtrail_audit_no_trails(self) -> None:
        auditor = CloudTrailAuditor(trails=[])
        result = auditor.audit()
        assert "CloudTrail" in result.module_name


class TestCISMapperEdgeCases:
    def test_map_empty_summary(self) -> None:
        mapper = CISMapper()
        summary = AuditSummary(results=[])
        mapper.enrich_findings(summary)
        assert summary.total_findings == 0

    def test_all_controls_have_ids(self) -> None:
        mapper = CISMapper()
        for control in mapper.controls.values():
            assert control.control_id
            assert control.title


class TestExporterEdgeCases:
    def test_export_empty_summary(self) -> None:
        summary = AuditSummary(results=[])
        exporter = AuditExporter(summary)
        output = exporter.to_json()
        assert '"findings": []' in output

    def test_csv_empty_summary(self) -> None:
        summary = AuditSummary(results=[])
        exporter = AuditExporter(summary)
        csv_out = exporter.to_csv()
        lines = csv_out.strip().split("\n")
        assert len(lines) == 1  # header only


class TestSeverityOrdering:
    def test_severity_values(self) -> None:
        assert Severity.CRITICAL.value == "CRITICAL"
        assert Severity.LOW.value == "LOW"

    def test_all_severity_levels_exist(self) -> None:
        levels = {s.value for s in Severity}
        assert "CRITICAL" in levels
        assert "HIGH" in levels
        assert "MEDIUM" in levels
        assert "LOW" in levels
        assert "INFO" in levels
