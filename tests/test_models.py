"""Tests for data models."""

from __future__ import annotations

from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    AuditSummary,
    CISControl,
    Finding,
    Severity,
)


class TestSeverity:
    def test_severity_values(self) -> None:
        assert Severity.CRITICAL.value == "CRITICAL"
        assert Severity.HIGH.value == "HIGH"
        assert Severity.MEDIUM.value == "MEDIUM"
        assert Severity.LOW.value == "LOW"
        assert Severity.INFO.value == "INFO"

    def test_severity_count(self) -> None:
        assert len(Severity) == 5


class TestFinding:
    def test_finding_creation(self, sample_finding: Finding) -> None:
        assert sample_finding.finding_id == "TEST-001"
        assert sample_finding.severity == Severity.HIGH
        assert sample_finding.category == AuditCategory.GENERAL

    def test_finding_cis_control_ids_empty(self, sample_finding: Finding) -> None:
        assert sample_finding.cis_control_ids == []

    def test_finding_cis_control_ids_populated(self, sample_finding: Finding) -> None:
        control = CISControl(
            control_id="1.4",
            title="Test Control",
            description="Test",
            section="IAM",
        )
        sample_finding.cis_controls = [control]
        assert sample_finding.cis_control_ids == ["1.4"]

    def test_finding_metadata_default_empty(self, sample_finding: Finding) -> None:
        assert sample_finding.metadata == {}


class TestAuditResult:
    def test_checks_failed(self, sample_audit_result: AuditResult) -> None:
        assert sample_audit_result.checks_failed == 1

    def test_checks_all_passed(self) -> None:
        result = AuditResult(
            module_name="Test",
            category=AuditCategory.GENERAL,
            checks_performed=3,
            checks_passed=3,
        )
        assert result.checks_failed == 0


class TestAuditSummary:
    def test_total_findings(self, sample_audit_summary: AuditSummary) -> None:
        assert sample_audit_summary.total_findings == 1

    def test_findings_by_severity(self, sample_audit_summary: AuditSummary) -> None:
        by_sev = sample_audit_summary.findings_by_severity
        assert len(by_sev[Severity.HIGH]) == 1
        assert len(by_sev[Severity.CRITICAL]) == 0

    def test_all_findings(self, sample_audit_summary: AuditSummary) -> None:
        assert len(sample_audit_summary.all_findings) == 1

    def test_total_checks(self, sample_audit_summary: AuditSummary) -> None:
        assert sample_audit_summary.total_checks == 5

    def test_total_passed(self, sample_audit_summary: AuditSummary) -> None:
        assert sample_audit_summary.total_passed == 4


class TestCISControl:
    def test_full_id(self) -> None:
        control = CISControl(
            control_id="1.4",
            title="Test",
            description="Test",
            section="IAM",
        )
        assert control.full_id == "CIS 1.4"

    def test_default_profile_level(self) -> None:
        control = CISControl(
            control_id="1.4",
            title="Test",
            description="Test",
            section="IAM",
        )
        assert control.profile_level == 1
