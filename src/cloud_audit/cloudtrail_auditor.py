"""CloudTrail auditor -- checks trail configuration and logging settings."""

from __future__ import annotations

import time

from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    CloudTrailConfig,
    Finding,
    Severity,
)


class CloudTrailAuditor:
    """Audits CloudTrail configurations for logging and monitoring issues."""

    def __init__(self, trails: list[CloudTrailConfig]) -> None:
        self.trails = trails

    def audit(self) -> AuditResult:
        """Run all CloudTrail audit checks and return results."""
        start = time.time()
        result = AuditResult(
            module_name="CloudTrail Auditor",
            category=AuditCategory.CLOUDTRAIL,
        )

        checks: list[tuple[str, list[Finding]]] = [
            ("multi_region", self.check_multi_region()),
            ("log_validation", self.check_log_file_validation()),
            ("s3_logging", self.check_s3_bucket_logging()),
            ("cloudwatch", self.check_cloudwatch_integration()),
            ("encryption", self.check_encryption()),
            ("is_logging", self.check_is_logging()),
        ]

        for _name, findings in checks:
            result.checks_performed += 1
            if not findings:
                result.checks_passed += 1
            result.findings.extend(findings)

        result.duration_seconds = time.time() - start
        return result

    def check_multi_region(self) -> list[Finding]:
        """CIS 2.1: Ensure CloudTrail is enabled in all regions."""
        findings: list[Finding] = []
        has_multi_region = any(t.is_multi_region for t in self.trails)

        if not has_multi_region:
            for trail in self.trails:
                if not trail.is_multi_region:
                    findings.append(
                        Finding(
                            finding_id="CT-001",
                            title=f"Trail '{trail.trail_name}' is not multi-region",
                            description=(
                                f"CloudTrail trail '{trail.trail_name}' is not "
                                f"configured for multi-region logging. API activity "
                                f"in other regions will not be captured."
                            ),
                            severity=Severity.HIGH,
                            category=AuditCategory.CLOUDTRAIL,
                            resource=trail.trail_name,
                            remediation=(
                                f"Enable multi-region logging for trail "
                                f"'{trail.trail_name}' or create a new trail with "
                                f"multi-region enabled to capture API calls across "
                                f"all AWS regions."
                            ),
                            metadata={
                                "trail_name": trail.trail_name,
                                "is_multi_region": str(trail.is_multi_region),
                            },
                        )
                    )
        return findings

    def check_log_file_validation(self) -> list[Finding]:
        """CIS 2.2: Ensure CloudTrail log file validation is enabled."""
        findings: list[Finding] = []
        for trail in self.trails:
            if not trail.log_file_validation:
                findings.append(
                    Finding(
                        finding_id="CT-002",
                        title=f"Trail '{trail.trail_name}' lacks log file validation",
                        description=(
                            f"CloudTrail trail '{trail.trail_name}' does not have "
                            f"log file validation enabled. Without validation, it "
                            f"is not possible to verify log file integrity."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.CLOUDTRAIL,
                        resource=trail.trail_name,
                        remediation=(
                            f"Enable log file validation for trail "
                            f"'{trail.trail_name}' to ensure integrity of delivered "
                            f"log files using digest files with digital signatures."
                        ),
                        metadata={"trail_name": trail.trail_name},
                    )
                )
        return findings

    def check_s3_bucket_logging(self) -> list[Finding]:
        """CIS 2.6: Ensure S3 bucket access logging is enabled on CloudTrail S3 bucket."""
        findings: list[Finding] = []
        for trail in self.trails:
            if trail.s3_bucket_name and not trail.s3_bucket_logging:
                findings.append(
                    Finding(
                        finding_id="CT-003",
                        title=(
                            f"CloudTrail S3 bucket for '{trail.trail_name}' "
                            f"lacks access logging"
                        ),
                        description=(
                            f"The S3 bucket '{trail.s3_bucket_name}' used by "
                            f"CloudTrail trail '{trail.trail_name}' does not have "
                            f"access logging enabled. Access logs provide audit "
                            f"trail for the CloudTrail log files themselves."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.CLOUDTRAIL,
                        resource=trail.s3_bucket_name,
                        remediation=(
                            f"Enable server access logging on S3 bucket "
                            f"'{trail.s3_bucket_name}' to monitor access to "
                            f"CloudTrail log files."
                        ),
                        metadata={
                            "trail_name": trail.trail_name,
                            "s3_bucket": trail.s3_bucket_name,
                        },
                    )
                )
        return findings

    def check_cloudwatch_integration(self) -> list[Finding]:
        """Check if CloudTrail is integrated with CloudWatch Logs."""
        findings: list[Finding] = []
        for trail in self.trails:
            if not trail.cloudwatch_log_group:
                findings.append(
                    Finding(
                        finding_id="CT-004",
                        title=(
                            f"Trail '{trail.trail_name}' lacks CloudWatch "
                            f"integration"
                        ),
                        description=(
                            f"CloudTrail trail '{trail.trail_name}' is not "
                            f"integrated with CloudWatch Logs. CloudWatch "
                            f"integration enables real-time monitoring and "
                            f"alerting on API activity."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.CLOUDTRAIL,
                        resource=trail.trail_name,
                        remediation=(
                            f"Configure CloudWatch Logs integration for trail "
                            f"'{trail.trail_name}' to enable real-time monitoring "
                            f"and create metric filters for security-relevant events."
                        ),
                        metadata={"trail_name": trail.trail_name},
                    )
                )
        return findings

    def check_encryption(self) -> list[Finding]:
        """CIS 2.7: Ensure CloudTrail logs are encrypted at rest using KMS CMKs."""
        findings: list[Finding] = []
        for trail in self.trails:
            if not trail.kms_key_id:
                findings.append(
                    Finding(
                        finding_id="CT-005",
                        title=(
                            f"Trail '{trail.trail_name}' logs are not encrypted "
                            f"with KMS"
                        ),
                        description=(
                            f"CloudTrail trail '{trail.trail_name}' does not use "
                            f"SSE-KMS encryption. While S3 default encryption may "
                            f"be active, KMS CMK encryption provides additional "
                            f"access controls and audit capabilities."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.CLOUDTRAIL,
                        resource=trail.trail_name,
                        remediation=(
                            f"Configure SSE-KMS encryption for trail "
                            f"'{trail.trail_name}' using an AWS KMS customer-managed "
                            f"key (CMK) to enhance access control and auditability."
                        ),
                        metadata={"trail_name": trail.trail_name},
                    )
                )
        return findings

    def check_is_logging(self) -> list[Finding]:
        """Check if CloudTrail trails are actively logging."""
        findings: list[Finding] = []
        for trail in self.trails:
            if not trail.is_logging:
                findings.append(
                    Finding(
                        finding_id="CT-006",
                        title=f"Trail '{trail.trail_name}' is not actively logging",
                        description=(
                            f"CloudTrail trail '{trail.trail_name}' has logging "
                            f"disabled. No API activity is being recorded by this "
                            f"trail."
                        ),
                        severity=Severity.HIGH,
                        category=AuditCategory.CLOUDTRAIL,
                        resource=trail.trail_name,
                        remediation=(
                            f"Enable logging for trail '{trail.trail_name}' "
                            f"immediately to resume recording of API activity."
                        ),
                        metadata={"trail_name": trail.trail_name},
                    )
                )
        return findings
