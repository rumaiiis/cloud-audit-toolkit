"""Tests for CIS Benchmark mapper."""

from __future__ import annotations

from cloud_audit.cis_mapper import CIS_CONTROLS, FINDING_TO_CIS, CISMapper
from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    AuditSummary,
    Finding,
    Severity,
)


class TestCISMapper:
    def test_map_finding_with_controls(self) -> None:
        mapper = CISMapper()
        finding = Finding(
            finding_id="IAM-001",
            title="Root access keys",
            description="Root has access keys",
            severity=Severity.CRITICAL,
            category=AuditCategory.IAM,
            resource="root",
            remediation="Remove root keys",
        )
        controls = mapper.map_finding(finding)
        assert len(controls) == 1
        assert controls[0].control_id == "1.4"

    def test_map_finding_no_controls(self) -> None:
        mapper = CISMapper()
        finding = Finding(
            finding_id="IAM-005",
            title="Unused keys",
            description="Old keys",
            severity=Severity.MEDIUM,
            category=AuditCategory.IAM,
            resource="user",
            remediation="Rotate keys",
        )
        controls = mapper.map_finding(finding)
        assert len(controls) == 0

    def test_map_finding_multiple_controls(self) -> None:
        mapper = CISMapper()
        finding = Finding(
            finding_id="CT-004",
            title="No CloudWatch",
            description="Missing CloudWatch integration",
            severity=Severity.MEDIUM,
            category=AuditCategory.CLOUDTRAIL,
            resource="trail",
            remediation="Add CloudWatch",
        )
        controls = mapper.map_finding(finding)
        assert len(controls) >= 2

    def test_enrich_findings(self) -> None:
        mapper = CISMapper()
        finding = Finding(
            finding_id="IAM-001",
            title="Root keys",
            description="Root has keys",
            severity=Severity.CRITICAL,
            category=AuditCategory.IAM,
            resource="root",
            remediation="Remove keys",
        )
        result = AuditResult(
            module_name="IAM",
            category=AuditCategory.IAM,
            findings=[finding],
        )
        summary = AuditSummary(results=[result])
        mapper.enrich_findings(summary)
        assert len(finding.cis_controls) > 0

    def test_get_control(self) -> None:
        mapper = CISMapper()
        control = mapper.get_control("1.4")
        assert control is not None
        assert control.control_id == "1.4"

    def test_get_control_nonexistent(self) -> None:
        mapper = CISMapper()
        assert mapper.get_control("99.99") is None

    def test_get_all_controls(self) -> None:
        mapper = CISMapper()
        controls = mapper.get_all_controls()
        assert len(controls) == len(CIS_CONTROLS)

    def test_get_controls_by_section(self) -> None:
        mapper = CISMapper()
        sections = mapper.get_controls_by_section()
        assert "Identity and Access Management" in sections
        assert "Logging" in sections
        assert "Monitoring" in sections
        assert "Networking" in sections

    def test_get_failing_controls(self, full_audit_summary: AuditSummary) -> None:
        mapper = CISMapper()
        failing = mapper.get_failing_controls(full_audit_summary)
        assert len(failing) >= 5

    def test_get_passing_controls(self, full_audit_summary: AuditSummary) -> None:
        mapper = CISMapper()
        passing = mapper.get_passing_controls(full_audit_summary)
        failing = mapper.get_failing_controls(full_audit_summary)
        assert len(passing) + len(failing) == len(CIS_CONTROLS)

    def test_all_finding_ids_mapped(self) -> None:
        """Every finding ID should have an entry in the mapping."""
        expected_ids = {
            "IAM-001", "IAM-002", "IAM-003", "IAM-004", "IAM-005", "IAM-006", "IAM-007",
            "S3-001", "S3-002", "S3-003", "S3-004", "S3-005",
            "SG-001", "SG-002", "SG-003", "SG-004", "SG-005",
            "CT-001", "CT-002", "CT-003", "CT-004", "CT-005", "CT-006",
        }
        assert expected_ids == set(FINDING_TO_CIS.keys())
