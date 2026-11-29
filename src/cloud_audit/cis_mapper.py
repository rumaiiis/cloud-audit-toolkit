"""CIS AWS Foundations Benchmark v1.5 control mapper."""

from __future__ import annotations

from cloud_audit.models import AuditSummary, CISControl, Finding

# CIS AWS Foundations Benchmark v1.5 control definitions
CIS_CONTROLS: dict[str, CISControl] = {
    "1.4": CISControl(
        control_id="1.4",
        title="Ensure no 'root' user account access key exists",
        description=(
            "The 'root' user account is the most privileged user in an AWS account. "
            "AWS Access Keys provide programmatic access to a given account. It is "
            "recommended that all access keys associated with the 'root' user be "
            "removed."
        ),
        section="Identity and Access Management",
        profile_level=1,
    ),
    "1.5": CISControl(
        control_id="1.5",
        title="Ensure MFA is enabled for the 'root' user account",
        description=(
            "The 'root' user account is the most privileged user in an AWS account. "
            "MFA adds an extra layer of protection on top of a username and password. "
            "With MFA enabled, when a user signs in, they will be prompted for their "
            "password and an authentication code from their MFA device."
        ),
        section="Identity and Access Management",
        profile_level=1,
    ),
    "1.10": CISControl(
        control_id="1.10",
        title="Ensure multi-factor authentication (MFA) is enabled for all IAM users that have a console password",
        description=(
            "Multi-Factor Authentication (MFA) adds an extra layer of authentication "
            "assurance beyond traditional credentials. It is recommended that MFA be "
            "enabled for all accounts that have a console password."
        ),
        section="Identity and Access Management",
        profile_level=1,
    ),
    "1.16": CISControl(
        control_id="1.16",
        title="Ensure IAM policies are attached only to groups or roles",
        description=(
            "By default, IAM users, groups, and roles have no access to AWS resources. "
            "IAM policies are the means by which privileges are granted. It is "
            "recommended that IAM policies be applied directly to groups and roles but "
            "not users."
        ),
        section="Identity and Access Management",
        profile_level=1,
    ),
    "2.1": CISControl(
        control_id="2.1",
        title="Ensure CloudTrail is enabled in all regions",
        description=(
            "AWS CloudTrail is a web service that records AWS API calls for your "
            "account and delivers log files to you. It is recommended that CloudTrail "
            "be enabled in all regions."
        ),
        section="Logging",
        profile_level=1,
    ),
    "2.2": CISControl(
        control_id="2.2",
        title="Ensure CloudTrail log file validation is enabled",
        description=(
            "CloudTrail log file validation creates a digitally signed digest file "
            "containing a hash of each log that CloudTrail writes to S3. These files "
            "can be used to determine whether a log file was modified after delivery."
        ),
        section="Logging",
        profile_level=2,
    ),
    "2.6": CISControl(
        control_id="2.6",
        title="Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket",
        description=(
            "S3 Bucket Access Logging generates a log that contains access records "
            "for each request made to your S3 bucket. It is recommended that bucket "
            "access logging be enabled on the CloudTrail S3 bucket."
        ),
        section="Logging",
        profile_level=1,
    ),
    "2.7": CISControl(
        control_id="2.7",
        title="Ensure CloudTrail logs are encrypted at rest using KMS CMKs",
        description=(
            "AWS CloudTrail is a web service that records AWS API calls for an "
            "account. The recorded information includes the caller identity, time, "
            "source IP, parameters, and response. Configuring SSE-KMS provides "
            "additional confidentiality controls on log data."
        ),
        section="Logging",
        profile_level=2,
    ),
    "3.1": CISControl(
        control_id="3.1",
        title="Ensure a log metric filter and alarm exist for unauthorized API calls",
        description=(
            "Real-time monitoring of API calls can be achieved by directing CloudTrail "
            "logs to CloudWatch Logs and establishing corresponding metric filters "
            "and alarms."
        ),
        section="Monitoring",
        profile_level=1,
    ),
    "3.3": CISControl(
        control_id="3.3",
        title="Ensure a log metric filter and alarm exist for usage of 'root' account",
        description=(
            "It is recommended that a metric filter and alarm be established for "
            "'root' login attempts."
        ),
        section="Monitoring",
        profile_level=1,
    ),
    "3.4": CISControl(
        control_id="3.4",
        title="Ensure a log metric filter and alarm exist for IAM policy changes",
        description=(
            "It is recommended that a metric filter and alarm be established for "
            "changes made to Identity and Access Management (IAM) policies."
        ),
        section="Monitoring",
        profile_level=1,
    ),
    "3.5": CISControl(
        control_id="3.5",
        title="Ensure a log metric filter and alarm exist for CloudTrail configuration changes",
        description=(
            "It is recommended that a metric filter and alarm be established for "
            "detecting changes to CloudTrail configuration."
        ),
        section="Monitoring",
        profile_level=1,
    ),
    "3.8": CISControl(
        control_id="3.8",
        title="Ensure a log metric filter and alarm exist for S3 bucket policy changes",
        description=(
            "It is recommended that a metric filter and alarm be established for "
            "changes to S3 bucket policies."
        ),
        section="Monitoring",
        profile_level=1,
    ),
    "3.10": CISControl(
        control_id="3.10",
        title="Ensure a log metric filter and alarm exist for security group changes",
        description=(
            "It is recommended that a metric filter and alarm be established for "
            "detecting changes to security groups."
        ),
        section="Monitoring",
        profile_level=2,
    ),
    "3.14": CISControl(
        control_id="3.14",
        title="Ensure a log metric filter and alarm exist for VPC changes",
        description=(
            "It is recommended that a metric filter and alarm be established for "
            "changes made to VPCs."
        ),
        section="Monitoring",
        profile_level=1,
    ),
    "4.1": CISControl(
        control_id="4.1",
        title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 22",
        description=(
            "Security groups provide stateful filtering of ingress and egress network "
            "traffic to AWS resources. It is recommended that no security group allows "
            "unrestricted ingress access to port 22."
        ),
        section="Networking",
        profile_level=1,
    ),
    "4.2": CISControl(
        control_id="4.2",
        title="Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389",
        description=(
            "Security groups provide stateful filtering of ingress and egress network "
            "traffic to AWS resources. It is recommended that no security group allows "
            "unrestricted ingress access to port 3389."
        ),
        section="Networking",
        profile_level=1,
    ),
}

# Mapping from finding IDs to CIS control IDs
FINDING_TO_CIS: dict[str, list[str]] = {
    "IAM-001": ["1.4"],
    "IAM-002": ["1.5"],
    "IAM-003": ["1.5", "1.10"],
    "IAM-004": ["1.16"],
    "IAM-005": [],
    "IAM-006": ["1.16"],
    "IAM-007": ["1.10"],
    "S3-001": ["3.8"],
    "S3-002": ["3.8"],
    "S3-003": [],
    "S3-004": [],
    "S3-005": ["2.6"],
    "SG-001": ["4.1", "3.10"],
    "SG-002": ["4.2", "3.10"],
    "SG-003": ["3.10"],
    "SG-004": ["3.10"],
    "SG-005": [],
    "CT-001": ["2.1", "3.1"],
    "CT-002": ["2.2"],
    "CT-003": ["2.6"],
    "CT-004": ["3.1", "3.3", "3.4", "3.5"],
    "CT-005": ["2.7"],
    "CT-006": ["2.1"],
}


class CISMapper:
    """Maps audit findings to CIS AWS Foundations Benchmark controls."""

    def __init__(self) -> None:
        self.controls = CIS_CONTROLS
        self.mapping = FINDING_TO_CIS

    def map_finding(self, finding: Finding) -> list[CISControl]:
        """Map a finding to its related CIS controls."""
        control_ids = self.mapping.get(finding.finding_id, [])
        controls: list[CISControl] = []
        for cid in control_ids:
            if cid in self.controls:
                controls.append(self.controls[cid])
        return controls

    def enrich_findings(self, summary: AuditSummary) -> AuditSummary:
        """Add CIS control mappings to all findings in an audit summary."""
        for audit_result in summary.results:
            for finding in audit_result.findings:
                finding.cis_controls = self.map_finding(finding)
        return summary

    def get_control(self, control_id: str) -> CISControl | None:
        """Get a CIS control by its ID."""
        return self.controls.get(control_id)

    def get_all_controls(self) -> list[CISControl]:
        """Get all defined CIS controls."""
        return list(self.controls.values())

    def get_controls_by_section(self) -> dict[str, list[CISControl]]:
        """Group CIS controls by their section."""
        sections: dict[str, list[CISControl]] = {}
        for control in self.controls.values():
            if control.section not in sections:
                sections[control.section] = []
            sections[control.section].append(control)
        return sections

    def get_failing_controls(self, summary: AuditSummary) -> list[CISControl]:
        """Get CIS controls that have associated findings (failures)."""
        failing_ids: set[str] = set()
        for audit_result in summary.results:
            for finding in audit_result.findings:
                control_ids = self.mapping.get(finding.finding_id, [])
                failing_ids.update(control_ids)
        return [
            self.controls[cid]
            for cid in sorted(failing_ids)
            if cid in self.controls
        ]

    def get_passing_controls(self, summary: AuditSummary) -> list[CISControl]:
        """Get CIS controls with no associated findings (passes)."""
        failing = {c.control_id for c in self.get_failing_controls(summary)}
        return [
            c for c in self.controls.values()
            if c.control_id not in failing
        ]
