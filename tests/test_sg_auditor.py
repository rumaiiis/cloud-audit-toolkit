"""Tests for security group auditor."""

from __future__ import annotations

from cloud_audit.models import SecurityGroup, SecurityGroupRule, Severity
from cloud_audit.sg_auditor import SGAuditor


class TestSGAuditor:
    def test_audit_returns_result(
        self,
        mock_security_groups: list[SecurityGroup],
    ) -> None:
        auditor = SGAuditor(security_groups=mock_security_groups)
        result = auditor.audit()
        assert result.module_name == "Security Group Auditor"
        assert result.checks_performed == 5

    def test_unrestricted_ssh_detected(
        self,
        mock_security_groups: list[SecurityGroup],
    ) -> None:
        auditor = SGAuditor(security_groups=mock_security_groups)
        findings = auditor.check_unrestricted_ssh()
        assert len(findings) >= 1
        assert all(f.finding_id == "SG-001" for f in findings)
        assert all(f.severity == Severity.HIGH for f in findings)

    def test_unrestricted_rdp_detected(
        self,
        mock_security_groups: list[SecurityGroup],
    ) -> None:
        auditor = SGAuditor(security_groups=mock_security_groups)
        findings = auditor.check_unrestricted_rdp()
        assert len(findings) >= 1
        assert all(f.finding_id == "SG-002" for f in findings)

    def test_unrestricted_databases_detected(
        self,
        mock_security_groups: list[SecurityGroup],
    ) -> None:
        auditor = SGAuditor(security_groups=mock_security_groups)
        findings = auditor.check_unrestricted_databases()
        assert len(findings) >= 1

    def test_broad_cidr_detected(
        self,
        mock_security_groups: list[SecurityGroup],
    ) -> None:
        auditor = SGAuditor(security_groups=mock_security_groups)
        findings = auditor.check_broad_cidr_ranges()
        assert len(findings) >= 1

    def test_unused_sg_detected(
        self,
        mock_security_groups: list[SecurityGroup],
    ) -> None:
        auditor = SGAuditor(security_groups=mock_security_groups)
        findings = auditor.check_unused_security_groups()
        assert len(findings) >= 1
        assert all(f.severity == Severity.LOW for f in findings)

    def test_no_findings_for_secure_sg(self) -> None:
        sg = SecurityGroup(
            group_id="sg-secure",
            group_name="secure-sg",
            description="Well configured",
            vpc_id="vpc-123",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="tcp",
                    from_port=443,
                    to_port=443,
                    cidr="10.0.1.0/24",
                ),
            ],
            attached_instances=["i-123"],
        )
        auditor = SGAuditor(security_groups=[sg])
        result = auditor.audit()
        assert len(result.findings) == 0

    def test_all_traffic_open_detected(self) -> None:
        sg = SecurityGroup(
            group_id="sg-allopen",
            group_name="all-open-sg",
            description="Everything open",
            vpc_id="vpc-123",
            inbound_rules=[
                SecurityGroupRule(
                    protocol="-1",
                    from_port=0,
                    to_port=65535,
                    cidr="0.0.0.0/0",
                ),
            ],
            attached_instances=["i-456"],
        )
        auditor = SGAuditor(security_groups=[sg])
        result = auditor.audit()
        # Should detect SSH, RDP, and database ports
        assert len(result.findings) >= 3
