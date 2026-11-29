"""IAM security auditor -- checks users, policies, and access keys."""

from __future__ import annotations

import time
from datetime import datetime, timedelta

from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    Finding,
    IAMPolicy,
    IAMPolicyStatement,
    IAMUser,
    Severity,
)


class IAMAuditor:
    """Audits IAM configuration for security issues."""

    ACCESS_KEY_MAX_AGE_DAYS: int = 90

    def __init__(
        self,
        users: list[IAMUser],
        policies: list[IAMPolicy],
    ) -> None:
        self.users = users
        self.policies = policies

    def audit(self) -> AuditResult:
        """Run all IAM audit checks and return results."""
        start = time.time()
        result = AuditResult(
            module_name="IAM Auditor",
            category=AuditCategory.IAM,
        )

        checks: list[tuple[str, list[Finding]]] = [
            ("root_access_keys", self.check_root_access_keys()),
            ("root_mfa", self.check_root_mfa()),
            ("admin_without_mfa", self.check_admin_without_mfa()),
            ("wildcard_permissions", self.check_wildcard_permissions()),
            ("unused_access_keys", self.check_unused_access_keys()),
            ("policies_on_users", self.check_policies_on_users()),
            ("console_without_mfa", self.check_console_without_mfa()),
        ]

        for _name, findings in checks:
            result.checks_performed += 1
            if not findings:
                result.checks_passed += 1
            result.findings.extend(findings)

        result.duration_seconds = time.time() - start
        return result

    def check_root_access_keys(self) -> list[Finding]:
        """CIS 1.4: Ensure no root account access key exists."""
        findings: list[Finding] = []
        for user in self.users:
            if user.is_root and user.access_keys:
                active_keys = [k for k in user.access_keys if k.status == "Active"]
                if active_keys:
                    findings.append(
                        Finding(
                            finding_id="IAM-001",
                            title="Root account has active access keys",
                            description=(
                                f"The root account has {len(active_keys)} active "
                                f"access key(s). Root access keys provide unrestricted "
                                f"access to all AWS resources and should be removed."
                            ),
                            severity=Severity.CRITICAL,
                            category=AuditCategory.IAM,
                            resource=user.arn,
                            remediation=(
                                "Delete root account access keys immediately. Use IAM "
                                "users with appropriate permissions instead. Navigate to "
                                "Security Credentials in the AWS Console under the root "
                                "account and deactivate/delete all access keys."
                            ),
                            metadata={
                                "key_count": str(len(active_keys)),
                                "key_ids": ", ".join(k.key_id for k in active_keys),
                            },
                        )
                    )
        return findings

    def check_root_mfa(self) -> list[Finding]:
        """CIS 1.5: Ensure MFA is enabled for the root account."""
        findings: list[Finding] = []
        for user in self.users:
            if user.is_root and not user.has_mfa:
                findings.append(
                    Finding(
                        finding_id="IAM-002",
                        title="Root account MFA is not enabled",
                        description=(
                            "The root account does not have multi-factor "
                            "authentication (MFA) enabled. The root account has "
                            "unrestricted access to all AWS resources."
                        ),
                        severity=Severity.CRITICAL,
                        category=AuditCategory.IAM,
                        resource=user.arn,
                        remediation=(
                            "Enable MFA for the root account using a hardware MFA "
                            "device or virtual MFA application. Navigate to the IAM "
                            "console -- Security Credentials -- Assign MFA device."
                        ),
                    )
                )
        return findings

    def check_admin_without_mfa(self) -> list[Finding]:
        """Check for admin users without MFA enabled."""
        findings: list[Finding] = []
        admin_policy_names = {"AdministratorAccess", "AdminAccess-Wildcard"}

        for user in self.users:
            if user.is_root:
                continue
            is_admin = any(
                any(name in p for name in admin_policy_names)
                for p in user.attached_policies
            )
            if is_admin and not user.has_mfa and user.has_console_access:
                findings.append(
                    Finding(
                        finding_id="IAM-003",
                        title=f"Admin user '{user.username}' lacks MFA",
                        description=(
                            f"User '{user.username}' has administrator access but "
                            f"does not have MFA enabled. This allows full AWS access "
                            f"with only a password."
                        ),
                        severity=Severity.CRITICAL,
                        category=AuditCategory.IAM,
                        resource=user.arn,
                        remediation=(
                            f"Enable MFA for user '{user.username}' immediately. "
                            f"Use the IAM console to assign a virtual or hardware "
                            f"MFA device."
                        ),
                        metadata={"username": user.username},
                    )
                )
        return findings

    def check_wildcard_permissions(self) -> list[Finding]:
        """Check for policies with wildcard (*:*) permissions."""
        findings: list[Finding] = []
        for policy in self.policies:
            for statement in policy.statement:
                if self._is_wildcard_statement(statement):
                    findings.append(
                        Finding(
                            finding_id="IAM-004",
                            title=f"Policy '{policy.policy_name}' has wildcard permissions",
                            description=(
                                f"Policy '{policy.policy_name}' grants '{statement.effect}' "
                                f"on all actions ('*') for all resources ('*'). This is "
                                f"equivalent to full administrator access."
                            ),
                            severity=Severity.HIGH,
                            category=AuditCategory.IAM,
                            resource=policy.arn,
                            remediation=(
                                f"Review and restrict policy '{policy.policy_name}' to "
                                f"grant only the minimum permissions required. Replace "
                                f"wildcard actions with specific service actions."
                            ),
                            metadata={
                                "policy_name": policy.policy_name,
                                "attached_to_users": ", ".join(policy.attached_to_users),
                            },
                        )
                    )
        return findings

    def check_unused_access_keys(self) -> list[Finding]:
        """Check for access keys not used in over 90 days."""
        findings: list[Finding] = []
        cutoff = datetime.utcnow() - timedelta(days=self.ACCESS_KEY_MAX_AGE_DAYS)

        for user in self.users:
            if user.is_root:
                continue
            for key in user.access_keys:
                if key.status != "Active":
                    continue
                last_used = key.last_used or key.created_date
                if last_used and last_used < cutoff:
                    days_unused = (datetime.utcnow() - last_used).days
                    findings.append(
                        Finding(
                            finding_id="IAM-005",
                            title=f"Unused access key for '{user.username}'",
                            description=(
                                f"Access key '{key.key_id}' for user "
                                f"'{user.username}' has not been used in "
                                f"{days_unused} days (threshold: "
                                f"{self.ACCESS_KEY_MAX_AGE_DAYS} days)."
                            ),
                            severity=Severity.MEDIUM,
                            category=AuditCategory.IAM,
                            resource=user.arn,
                            remediation=(
                                f"Deactivate or delete access key '{key.key_id}' "
                                f"for user '{user.username}'. If the key is still "
                                f"needed, rotate it and update any applications."
                            ),
                            metadata={
                                "key_id": key.key_id,
                                "days_unused": str(days_unused),
                                "username": user.username,
                            },
                        )
                    )
        return findings

    def check_policies_on_users(self) -> list[Finding]:
        """CIS 1.16: Ensure IAM policies are attached only to groups or roles."""
        findings: list[Finding] = []
        for policy in self.policies:
            if policy.attached_to_users:
                findings.append(
                    Finding(
                        finding_id="IAM-006",
                        title=f"Policy '{policy.policy_name}' attached directly to users",
                        description=(
                            f"Policy '{policy.policy_name}' is attached directly to "
                            f"user(s): {', '.join(policy.attached_to_users)}. IAM "
                            f"best practices recommend attaching policies to groups "
                            f"or roles instead."
                        ),
                        severity=Severity.LOW,
                        category=AuditCategory.IAM,
                        resource=policy.arn,
                        remediation=(
                            f"Create an IAM group with policy '{policy.policy_name}' "
                            f"attached and add the users to the group. Remove the "
                            f"direct policy attachment from the users."
                        ),
                        metadata={
                            "policy_name": policy.policy_name,
                            "users": ", ".join(policy.attached_to_users),
                        },
                    )
                )
        return findings

    def check_console_without_mfa(self) -> list[Finding]:
        """CIS 1.10: Ensure MFA is enabled for all IAM users with console access."""
        findings: list[Finding] = []
        for user in self.users:
            if user.is_root:
                continue
            if user.has_console_access and not user.has_mfa:
                # Skip if already flagged as admin without MFA
                findings.append(
                    Finding(
                        finding_id="IAM-007",
                        title=f"Console user '{user.username}' lacks MFA",
                        description=(
                            f"User '{user.username}' has console access but MFA "
                            f"is not enabled. All users with console access should "
                            f"have MFA to protect against credential compromise."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.IAM,
                        resource=user.arn,
                        remediation=(
                            f"Enable MFA for user '{user.username}'. Consider "
                            f"enforcing MFA via an IAM policy condition."
                        ),
                        metadata={"username": user.username},
                    )
                )
        return findings

    @staticmethod
    def _is_wildcard_statement(statement: IAMPolicyStatement) -> bool:
        """Check if a policy statement has wildcard permissions."""
        has_wildcard_action = "*" in statement.actions
        has_wildcard_resource = "*" in statement.resources
        return (
            statement.effect == "Allow"
            and has_wildcard_action
            and has_wildcard_resource
        )
