"""Multi-framework compliance mapping for audit findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from cloud_audit.models import AuditSummary, Finding, Severity


@dataclass
class ComplianceControl:
    control_id: str
    title: str
    framework: str
    description: str = ""
    severity: Severity = Severity.MEDIUM

    @property
    def full_ref(self) -> str:
        return f"{self.framework} {self.control_id}"


FRAMEWORK_CONTROLS: dict[str, list[ComplianceControl]] = {
    "CIS": [
        ComplianceControl("1.1", "Avoid use of root account", "CIS", "Ensure root account is not used for daily tasks"),
        ComplianceControl("1.4", "Ensure no root access keys exist", "CIS", "Root account should not have access keys"),
        ComplianceControl("1.5", "Ensure MFA is enabled for root", "CIS", "Hardware or virtual MFA on root account"),
        ComplianceControl("1.10", "Ensure MFA enabled for console users", "CIS", "All IAM users with console access need MFA"),
        ComplianceControl("1.12", "Ensure no unused credentials", "CIS", "Disable credentials not used in 90 days"),
        ComplianceControl("1.16", "Ensure IAM policies not attached to users", "CIS", "Policies should attach to groups or roles"),
        ComplianceControl("2.1", "Ensure CloudTrail enabled in all regions", "CIS", "Multi-region trail for API logging"),
        ComplianceControl("2.2", "Ensure log file validation enabled", "CIS", "Detect tampering of CloudTrail logs"),
        ComplianceControl("2.4", "Ensure CloudTrail integrated with CloudWatch", "CIS", "Real-time log analysis capability"),
        ComplianceControl("2.6", "Ensure S3 bucket access logging", "CIS", "Track requests to CloudTrail bucket"),
        ComplianceControl("2.7", "Ensure CloudTrail logs encrypted at rest", "CIS", "SSE-KMS encryption on log files"),
        ComplianceControl("3.1", "Ensure S3 buckets not publicly accessible", "CIS", "Block public access on all buckets"),
        ComplianceControl("3.5", "Ensure S3 default encryption enabled", "CIS", "SSE-S3 or SSE-KMS on all buckets"),
        ComplianceControl("4.1", "Ensure no unrestricted SSH", "CIS", "Security groups should not allow 0.0.0.0/0 on port 22"),
        ComplianceControl("4.2", "Ensure no unrestricted RDP", "CIS", "Security groups should not allow 0.0.0.0/0 on port 3389"),
    ],
    "NIST": [
        ComplianceControl("AC-2", "Account Management", "NIST", "Manage system accounts, group memberships, privileges"),
        ComplianceControl("AC-3", "Access Enforcement", "NIST", "Enforce approved authorizations for logical access"),
        ComplianceControl("AC-6", "Least Privilege", "NIST", "Employ least privilege principle for access"),
        ComplianceControl("AU-2", "Audit Events", "NIST", "Define and enable auditable events"),
        ComplianceControl("AU-3", "Content of Audit Records", "NIST", "Audit records contain required information"),
        ComplianceControl("AU-6", "Audit Review and Analysis", "NIST", "Review and analyze audit records"),
        ComplianceControl("AU-9", "Protection of Audit Information", "NIST", "Protect audit information from unauthorized access"),
        ComplianceControl("CM-6", "Configuration Settings", "NIST", "Establish and enforce security configuration settings"),
        ComplianceControl("IA-2", "Identification and Authentication", "NIST", "Uniquely identify and authenticate users"),
        ComplianceControl("IA-5", "Authenticator Management", "NIST", "Manage authenticators (passwords, keys, tokens)"),
        ComplianceControl("SC-7", "Boundary Protection", "NIST", "Monitor and control communications at boundary"),
        ComplianceControl("SC-8", "Transmission Confidentiality", "NIST", "Protect transmitted information confidentiality"),
        ComplianceControl("SC-13", "Cryptographic Protection", "NIST", "Use FIPS-validated cryptography"),
        ComplianceControl("SC-28", "Protection of Information at Rest", "NIST", "Protect the confidentiality of information at rest"),
        ComplianceControl("SI-4", "System Monitoring", "NIST", "Monitor the system to detect attacks and anomalies"),
    ],
    "ISO27001": [
        ComplianceControl("A.5.15", "Access Control", "ISO27001", "Rules for access control shall be established"),
        ComplianceControl("A.5.17", "Authentication Information", "ISO27001", "Allocation of authentication info shall be controlled"),
        ComplianceControl("A.8.2", "Privileged Access Rights", "ISO27001", "Restrict and manage privileged access"),
        ComplianceControl("A.8.3", "Information Access Restriction", "ISO27001", "Access to information shall follow access control policy"),
        ComplianceControl("A.8.5", "Secure Authentication", "ISO27001", "Secure authentication technologies and procedures"),
        ComplianceControl("A.8.9", "Configuration Management", "ISO27001", "Configurations shall be established, documented, monitored"),
        ComplianceControl("A.8.15", "Logging", "ISO27001", "Logs recording activities shall be produced and stored"),
        ComplianceControl("A.8.16", "Monitoring Activities", "ISO27001", "Networks, systems shall be monitored for anomalous behavior"),
        ComplianceControl("A.8.20", "Network Security", "ISO27001", "Networks and network devices shall be secured and managed"),
        ComplianceControl("A.8.24", "Use of Cryptography", "ISO27001", "Rules for use of cryptography shall be defined"),
    ],
}

FINDING_TO_FRAMEWORK: dict[str, dict[str, list[str]]] = {
    "iam-mfa-disabled": {
        "CIS": ["1.10"],
        "NIST": ["IA-2", "IA-5"],
        "ISO27001": ["A.5.17", "A.8.5"],
    },
    "iam-root-access-key": {
        "CIS": ["1.4"],
        "NIST": ["AC-6", "IA-2"],
        "ISO27001": ["A.8.2"],
    },
    "iam-admin-policy": {
        "CIS": ["1.16"],
        "NIST": ["AC-6", "AC-3"],
        "ISO27001": ["A.5.15", "A.8.3"],
    },
    "iam-unused-credentials": {
        "CIS": ["1.12"],
        "NIST": ["AC-2", "IA-5"],
        "ISO27001": ["A.5.17"],
    },
    "iam-wildcard-actions": {
        "CIS": ["1.16"],
        "NIST": ["AC-6"],
        "ISO27001": ["A.5.15", "A.8.3"],
    },
    "s3-public-access": {
        "CIS": ["3.1"],
        "NIST": ["AC-3", "SC-7"],
        "ISO27001": ["A.8.3", "A.8.20"],
    },
    "s3-no-encryption": {
        "CIS": ["3.5"],
        "NIST": ["SC-13", "SC-28"],
        "ISO27001": ["A.8.24"],
    },
    "s3-no-versioning": {
        "NIST": ["AU-9"],
        "ISO27001": ["A.8.9"],
    },
    "s3-no-logging": {
        "CIS": ["2.6"],
        "NIST": ["AU-2", "AU-3"],
        "ISO27001": ["A.8.15"],
    },
    "sg-unrestricted-ssh": {
        "CIS": ["4.1"],
        "NIST": ["SC-7", "CM-6"],
        "ISO27001": ["A.8.20"],
    },
    "sg-unrestricted-rdp": {
        "CIS": ["4.2"],
        "NIST": ["SC-7", "CM-6"],
        "ISO27001": ["A.8.20"],
    },
    "sg-unrestricted-all": {
        "CIS": ["4.1", "4.2"],
        "NIST": ["SC-7"],
        "ISO27001": ["A.8.20"],
    },
    "cloudtrail-not-multiregion": {
        "CIS": ["2.1"],
        "NIST": ["AU-2", "AU-6"],
        "ISO27001": ["A.8.15", "A.8.16"],
    },
    "cloudtrail-no-validation": {
        "CIS": ["2.2"],
        "NIST": ["AU-9"],
        "ISO27001": ["A.8.15"],
    },
    "cloudtrail-no-cloudwatch": {
        "CIS": ["2.4"],
        "NIST": ["AU-6", "SI-4"],
        "ISO27001": ["A.8.16"],
    },
    "cloudtrail-no-encryption": {
        "CIS": ["2.7"],
        "NIST": ["SC-13", "SC-28"],
        "ISO27001": ["A.8.24"],
    },
}


@dataclass
class ComplianceResult:
    framework: str
    total_controls: int = 0
    passing_controls: int = 0
    failing_controls: int = 0
    not_assessed: int = 0
    control_results: dict[str, str] = field(default_factory=dict)

    @property
    def score(self) -> float:
        assessed = self.passing_controls + self.failing_controls
        if assessed == 0:
            return 0.0
        return (self.passing_controls / assessed) * 100


def _normalize_finding_id(finding_id: str) -> str:
    parts = finding_id.lower().split("-")
    if len(parts) >= 3:
        return "-".join(parts[:3])
    return finding_id.lower()


def map_compliance(
    summary: AuditSummary,
    frameworks: Optional[list[str]] = None,
) -> dict[str, ComplianceResult]:
    if frameworks is None:
        frameworks = list(FRAMEWORK_CONTROLS.keys())

    failing_ids: set[str] = set()
    for f in summary.all_findings:
        norm = _normalize_finding_id(f.finding_id)
        failing_ids.add(norm)

    results: dict[str, ComplianceResult] = {}

    for fw in frameworks:
        controls = FRAMEWORK_CONTROLS.get(fw, [])
        cr = ComplianceResult(framework=fw, total_controls=len(controls))

        mapped_controls: dict[str, bool] = {}

        for norm_id, fw_map in FINDING_TO_FRAMEWORK.items():
            if fw not in fw_map:
                continue
            is_failing = any(
                norm_id in _normalize_finding_id(fid)
                or _normalize_finding_id(fid).startswith(norm_id)
                for fid in [f.finding_id for f in summary.all_findings]
            )
            for ctrl_id in fw_map[fw]:
                if ctrl_id in mapped_controls:
                    if is_failing:
                        mapped_controls[ctrl_id] = False
                else:
                    mapped_controls[ctrl_id] = not is_failing

        for ctrl in controls:
            if ctrl.control_id in mapped_controls:
                status = "PASS" if mapped_controls[ctrl.control_id] else "FAIL"
                cr.control_results[ctrl.control_id] = status
                if status == "PASS":
                    cr.passing_controls += 1
                else:
                    cr.failing_controls += 1
            else:
                cr.control_results[ctrl.control_id] = "NOT_ASSESSED"
                cr.not_assessed += 1

        results[fw] = cr

    return results


def get_framework_controls(framework: str) -> list[ComplianceControl]:
    return FRAMEWORK_CONTROLS.get(framework, [])


def get_all_frameworks() -> list[str]:
    return list(FRAMEWORK_CONTROLS.keys())
