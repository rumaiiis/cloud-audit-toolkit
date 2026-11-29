"""Tests for IAM auditor."""

from __future__ import annotations

from datetime import datetime, timedelta

from cloud_audit.iam_auditor import IAMAuditor
from cloud_audit.models import (
    IAMAccessKey,
    IAMPolicy,
    IAMPolicyStatement,
    IAMUser,
    Severity,
)


class TestIAMAuditor:
    def test_audit_returns_result(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        result = auditor.audit()
        assert result.module_name == "IAM Auditor"
        assert result.checks_performed > 0

    def test_root_access_keys_detected(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_root_access_keys()
        assert len(findings) == 1
        assert findings[0].finding_id == "IAM-001"
        assert findings[0].severity == Severity.CRITICAL

    def test_root_mfa_missing(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_root_mfa()
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_admin_without_mfa(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_admin_without_mfa()
        assert len(findings) >= 1
        assert all(f.severity == Severity.CRITICAL for f in findings)

    def test_wildcard_permissions(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_wildcard_permissions()
        assert len(findings) >= 1
        assert all(f.finding_id == "IAM-004" for f in findings)

    def test_unused_access_keys(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_unused_access_keys()
        assert len(findings) >= 1
        assert all(f.severity == Severity.MEDIUM for f in findings)

    def test_policies_on_users(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_policies_on_users()
        assert len(findings) >= 1

    def test_console_without_mfa(
        self,
        mock_iam_users: list[IAMUser],
        mock_iam_policies: list[IAMPolicy],
    ) -> None:
        auditor = IAMAuditor(users=mock_iam_users, policies=mock_iam_policies)
        findings = auditor.check_console_without_mfa()
        assert len(findings) >= 1

    def test_no_findings_for_secure_user(self) -> None:
        """A well-configured user should not produce findings."""
        secure_user = IAMUser(
            username="secure",
            user_id="AIDA_SECURE",
            arn="arn:aws:iam::123456789012:user/secure",
            has_console_access=True,
            has_mfa=True,
            access_keys=[
                IAMAccessKey(
                    key_id="AKIA_SECURE",
                    status="Active",
                    created_date=datetime.utcnow() - timedelta(days=10),
                    last_used=datetime.utcnow() - timedelta(days=1),
                ),
            ],
            groups=["developers"],
        )
        policy = IAMPolicy(
            policy_name="ReadOnly",
            policy_id="ANPA_RO",
            arn="arn:aws:iam::123456789012:policy/ReadOnly",
            statement=[
                IAMPolicyStatement(
                    effect="Allow",
                    actions=["s3:GetObject"],
                    resources=["arn:aws:s3:::bucket/*"],
                ),
            ],
            attached_to_groups=["developers"],
        )

        auditor = IAMAuditor(users=[secure_user], policies=[policy])
        result = auditor.audit()
        assert len(result.findings) == 0
