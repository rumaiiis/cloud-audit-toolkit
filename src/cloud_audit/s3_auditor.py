"""S3 bucket security auditor -- checks bucket policies, encryption, and access controls."""

from __future__ import annotations

import time

from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    Finding,
    S3BucketConfig,
    Severity,
)

# Tags that indicate sensitive data
SENSITIVE_DATA_TAGS: set[str] = {
    "confidential",
    "sensitive",
    "pii",
    "phi",
    "pci",
    "secret",
    "restricted",
}


class S3Auditor:
    """Audits S3 bucket configurations for security issues."""

    def __init__(self, buckets: list[S3BucketConfig]) -> None:
        self.buckets = buckets

    def audit(self) -> AuditResult:
        """Run all S3 audit checks and return results."""
        start = time.time()
        result = AuditResult(
            module_name="S3 Auditor",
            category=AuditCategory.S3,
        )

        checks: list[tuple[str, list[Finding]]] = [
            ("public_policies", self.check_public_policies()),
            ("public_acls", self.check_public_acls()),
            ("encryption", self.check_encryption()),
            ("versioning", self.check_versioning()),
            ("logging", self.check_logging()),
        ]

        for _name, findings in checks:
            result.checks_performed += 1
            if not findings:
                result.checks_passed += 1
            result.findings.extend(findings)

        result.duration_seconds = time.time() - start
        return result

    def check_public_policies(self) -> list[Finding]:
        """Check for S3 buckets with public bucket policies."""
        findings: list[Finding] = []
        for bucket in self.buckets:
            if bucket.is_public_policy:
                severity = self._get_public_severity(bucket)
                findings.append(
                    Finding(
                        finding_id="S3-001",
                        title=f"Bucket '{bucket.bucket_name}' has a public policy",
                        description=(
                            f"S3 bucket '{bucket.bucket_name}' has a bucket policy "
                            f"that allows public access. This may expose data to "
                            f"unauthorized users."
                        ),
                        severity=severity,
                        category=AuditCategory.S3,
                        resource=f"arn:aws:s3:::{bucket.bucket_name}",
                        remediation=(
                            f"Review and restrict the bucket policy for "
                            f"'{bucket.bucket_name}'. Enable S3 Block Public Access "
                            f"settings at the bucket or account level."
                        ),
                        metadata={
                            "bucket_name": bucket.bucket_name,
                            "region": bucket.region,
                            "block_public_access": str(bucket.block_public_access),
                        },
                    )
                )
        return findings

    def check_public_acls(self) -> list[Finding]:
        """Check for S3 buckets with public ACLs."""
        findings: list[Finding] = []
        for bucket in self.buckets:
            if bucket.is_public_acl:
                severity = self._get_public_severity(bucket)
                findings.append(
                    Finding(
                        finding_id="S3-002",
                        title=f"Bucket '{bucket.bucket_name}' has public ACL",
                        description=(
                            f"S3 bucket '{bucket.bucket_name}' has an ACL granting "
                            f"public access. Combined with public policy, this "
                            f"creates multiple exposure vectors."
                        ),
                        severity=severity,
                        category=AuditCategory.S3,
                        resource=f"arn:aws:s3:::{bucket.bucket_name}",
                        remediation=(
                            f"Remove public ACL grants from '{bucket.bucket_name}'. "
                            f"Enable S3 Block Public Access to prevent future "
                            f"public ACL configurations."
                        ),
                        metadata={
                            "bucket_name": bucket.bucket_name,
                            "region": bucket.region,
                        },
                    )
                )
        return findings

    def check_encryption(self) -> list[Finding]:
        """Check for S3 buckets without server-side encryption."""
        findings: list[Finding] = []
        for bucket in self.buckets:
            if not bucket.encryption_enabled:
                findings.append(
                    Finding(
                        finding_id="S3-003",
                        title=f"Bucket '{bucket.bucket_name}' lacks encryption",
                        description=(
                            f"S3 bucket '{bucket.bucket_name}' does not have "
                            f"server-side encryption enabled. Data at rest should "
                            f"be encrypted to protect against unauthorized access."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.S3,
                        resource=f"arn:aws:s3:::{bucket.bucket_name}",
                        remediation=(
                            f"Enable default server-side encryption for "
                            f"'{bucket.bucket_name}' using SSE-S3 (AES-256) or "
                            f"SSE-KMS for enhanced key management."
                        ),
                        metadata={
                            "bucket_name": bucket.bucket_name,
                            "region": bucket.region,
                        },
                    )
                )
        return findings

    def check_versioning(self) -> list[Finding]:
        """Check for S3 buckets without versioning enabled."""
        findings: list[Finding] = []
        for bucket in self.buckets:
            if not bucket.versioning_enabled:
                findings.append(
                    Finding(
                        finding_id="S3-004",
                        title=f"Bucket '{bucket.bucket_name}' lacks versioning",
                        description=(
                            f"S3 bucket '{bucket.bucket_name}' does not have "
                            f"versioning enabled. Versioning protects against "
                            f"accidental deletion and overwrites."
                        ),
                        severity=Severity.MEDIUM,
                        category=AuditCategory.S3,
                        resource=f"arn:aws:s3:::{bucket.bucket_name}",
                        remediation=(
                            f"Enable versioning for '{bucket.bucket_name}' to "
                            f"protect against accidental data loss. Consider "
                            f"lifecycle policies to manage version storage costs."
                        ),
                        metadata={
                            "bucket_name": bucket.bucket_name,
                            "region": bucket.region,
                        },
                    )
                )
        return findings

    def check_logging(self) -> list[Finding]:
        """Check for S3 buckets without access logging enabled."""
        findings: list[Finding] = []
        for bucket in self.buckets:
            if not bucket.logging_enabled:
                findings.append(
                    Finding(
                        finding_id="S3-005",
                        title=f"Bucket '{bucket.bucket_name}' lacks access logging",
                        description=(
                            f"S3 bucket '{bucket.bucket_name}' does not have "
                            f"server access logging enabled. Access logs provide "
                            f"detailed records for security and audit purposes."
                        ),
                        severity=Severity.LOW,
                        category=AuditCategory.S3,
                        resource=f"arn:aws:s3:::{bucket.bucket_name}",
                        remediation=(
                            f"Enable server access logging for '{bucket.bucket_name}' "
                            f"and configure a target bucket for log delivery."
                        ),
                        metadata={
                            "bucket_name": bucket.bucket_name,
                            "region": bucket.region,
                        },
                    )
                )
        return findings

    @staticmethod
    def _has_sensitive_tags(bucket: S3BucketConfig) -> bool:
        """Check if a bucket has tags indicating sensitive data."""
        for value in bucket.tags.values():
            if value.lower() in SENSITIVE_DATA_TAGS:
                return True
        return False

    @classmethod
    def _get_public_severity(cls, bucket: S3BucketConfig) -> Severity:
        """Determine severity based on whether bucket contains sensitive data."""
        if cls._has_sensitive_tags(bucket):
            return Severity.CRITICAL
        return Severity.HIGH
