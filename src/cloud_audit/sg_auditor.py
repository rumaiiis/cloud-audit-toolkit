"""Security group auditor -- checks for overly permissive network access rules."""

from __future__ import annotations

import time

from cloud_audit.models import (
    AuditCategory,
    AuditResult,
    Finding,
    SecurityGroup,
    SecurityGroupRule,
    Severity,
)

# Ports considered sensitive when exposed to the internet
SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
}

# CIDR ranges considered unrestricted
UNRESTRICTED_CIDRS: set[str] = {"0.0.0.0/0", "::/0"}

# CIDR prefix length threshold -- anything broader than /16 is flagged
BROAD_CIDR_THRESHOLD: int = 16


class SGAuditor:
    """Audits security group configurations for network security issues."""

    def __init__(self, security_groups: list[SecurityGroup]) -> None:
        self.security_groups = security_groups

    def audit(self) -> AuditResult:
        """Run all security group audit checks and return results."""
        start = time.time()
        result = AuditResult(
            module_name="Security Group Auditor",
            category=AuditCategory.SECURITY_GROUP,
        )

        checks: list[tuple[str, list[Finding]]] = [
            ("unrestricted_ssh", self.check_unrestricted_ssh()),
            ("unrestricted_rdp", self.check_unrestricted_rdp()),
            ("unrestricted_databases", self.check_unrestricted_databases()),
            ("broad_cidr_ranges", self.check_broad_cidr_ranges()),
            ("unused_groups", self.check_unused_security_groups()),
        ]

        for _name, findings in checks:
            result.checks_performed += 1
            if not findings:
                result.checks_passed += 1
            result.findings.extend(findings)

        result.duration_seconds = time.time() - start
        return result

    def check_unrestricted_ssh(self) -> list[Finding]:
        """CIS 4.1: Ensure no security groups allow ingress from 0.0.0.0/0 to port 22."""
        findings: list[Finding] = []
        for sg in self.security_groups:
            for rule in sg.inbound_rules:
                if self._is_unrestricted_port(rule, 22):
                    findings.append(
                        Finding(
                            finding_id="SG-001",
                            title=f"Security group '{sg.group_name}' allows SSH from anywhere",
                            description=(
                                f"Security group '{sg.group_name}' ({sg.group_id}) "
                                f"allows inbound SSH (port 22) from {rule.cidr}. "
                                f"This exposes the SSH service to the entire internet."
                            ),
                            severity=Severity.HIGH,
                            category=AuditCategory.SECURITY_GROUP,
                            resource=sg.group_id,
                            remediation=(
                                f"Restrict SSH access in '{sg.group_name}' to known "
                                f"IP ranges or use AWS Systems Manager Session Manager "
                                f"for remote access without exposing SSH."
                            ),
                            metadata={
                                "group_id": sg.group_id,
                                "group_name": sg.group_name,
                                "vpc_id": sg.vpc_id,
                                "port": "22",
                                "cidr": rule.cidr,
                            },
                        )
                    )
        return findings

    def check_unrestricted_rdp(self) -> list[Finding]:
        """CIS 4.2: Ensure no security groups allow ingress from 0.0.0.0/0 to port 3389."""
        findings: list[Finding] = []
        for sg in self.security_groups:
            for rule in sg.inbound_rules:
                if self._is_unrestricted_port(rule, 3389):
                    findings.append(
                        Finding(
                            finding_id="SG-002",
                            title=f"Security group '{sg.group_name}' allows RDP from anywhere",
                            description=(
                                f"Security group '{sg.group_name}' ({sg.group_id}) "
                                f"allows inbound RDP (port 3389) from {rule.cidr}. "
                                f"This exposes Windows Remote Desktop to the entire "
                                f"internet."
                            ),
                            severity=Severity.HIGH,
                            category=AuditCategory.SECURITY_GROUP,
                            resource=sg.group_id,
                            remediation=(
                                f"Restrict RDP access in '{sg.group_name}' to known "
                                f"IP ranges. Consider using a VPN or AWS Systems "
                                f"Manager for remote access."
                            ),
                            metadata={
                                "group_id": sg.group_id,
                                "group_name": sg.group_name,
                                "vpc_id": sg.vpc_id,
                                "port": "3389",
                                "cidr": rule.cidr,
                            },
                        )
                    )
        return findings

    def check_unrestricted_databases(self) -> list[Finding]:
        """Check for database ports open to the internet."""
        db_ports: dict[int, str] = {
            3306: "MySQL",
            5432: "PostgreSQL",
            1433: "MSSQL",
        }
        findings: list[Finding] = []
        for sg in self.security_groups:
            for rule in sg.inbound_rules:
                for port, db_name in db_ports.items():
                    if self._is_unrestricted_port(rule, port):
                        findings.append(
                            Finding(
                                finding_id="SG-003",
                                title=(
                                    f"Security group '{sg.group_name}' allows "
                                    f"{db_name} from anywhere"
                                ),
                                description=(
                                    f"Security group '{sg.group_name}' ({sg.group_id}) "
                                    f"allows inbound {db_name} (port {port}) from "
                                    f"{rule.cidr}. Database ports should never be "
                                    f"exposed to the internet."
                                ),
                                severity=Severity.HIGH,
                                category=AuditCategory.SECURITY_GROUP,
                                resource=sg.group_id,
                                remediation=(
                                    f"Restrict {db_name} access in '{sg.group_name}' "
                                    f"to application subnets only. Databases should "
                                    f"not be directly accessible from the internet."
                                ),
                                metadata={
                                    "group_id": sg.group_id,
                                    "group_name": sg.group_name,
                                    "vpc_id": sg.vpc_id,
                                    "port": str(port),
                                    "database": db_name,
                                    "cidr": rule.cidr,
                                },
                            )
                        )
        return findings

    def check_broad_cidr_ranges(self) -> list[Finding]:
        """Check for inbound rules with overly broad CIDR ranges."""
        findings: list[Finding] = []
        for sg in self.security_groups:
            for rule in sg.inbound_rules:
                if rule.cidr in UNRESTRICTED_CIDRS:
                    continue  # Handled by specific port checks
                prefix_len = self._get_cidr_prefix_length(rule.cidr)
                if prefix_len is not None and prefix_len < BROAD_CIDR_THRESHOLD:
                    findings.append(
                        Finding(
                            finding_id="SG-004",
                            title=(
                                f"Security group '{sg.group_name}' has broad "
                                f"CIDR range"
                            ),
                            description=(
                                f"Security group '{sg.group_name}' ({sg.group_id}) "
                                f"has an inbound rule with CIDR {rule.cidr} "
                                f"(/{prefix_len}) on port(s) {rule.from_port}-"
                                f"{rule.to_port}. This covers a very large IP range."
                            ),
                            severity=Severity.MEDIUM,
                            category=AuditCategory.SECURITY_GROUP,
                            resource=sg.group_id,
                            remediation=(
                                f"Narrow the CIDR range in '{sg.group_name}' to "
                                f"the minimum required IP range. Use /24 or smaller "
                                f"subnets where possible."
                            ),
                            metadata={
                                "group_id": sg.group_id,
                                "group_name": sg.group_name,
                                "cidr": rule.cidr,
                                "prefix_length": str(prefix_len),
                            },
                        )
                    )
        return findings

    def check_unused_security_groups(self) -> list[Finding]:
        """Check for security groups not attached to any instances."""
        findings: list[Finding] = []
        for sg in self.security_groups:
            if not sg.attached_instances:
                findings.append(
                    Finding(
                        finding_id="SG-005",
                        title=f"Security group '{sg.group_name}' is unused",
                        description=(
                            f"Security group '{sg.group_name}' ({sg.group_id}) "
                            f"is not attached to any instances. Unused security "
                            f"groups increase the attack surface and should be "
                            f"reviewed."
                        ),
                        severity=Severity.LOW,
                        category=AuditCategory.SECURITY_GROUP,
                        resource=sg.group_id,
                        remediation=(
                            f"Review security group '{sg.group_name}' and delete "
                            f"it if no longer needed. Unused security groups may "
                            f"indicate stale infrastructure."
                        ),
                        metadata={
                            "group_id": sg.group_id,
                            "group_name": sg.group_name,
                            "vpc_id": sg.vpc_id,
                        },
                    )
                )
        return findings

    @staticmethod
    def _is_unrestricted_port(rule: SecurityGroupRule, port: int) -> bool:
        """Check if a rule allows unrestricted access to a specific port."""
        if rule.cidr not in UNRESTRICTED_CIDRS:
            return False
        return rule.from_port <= port <= rule.to_port

    @staticmethod
    def _get_cidr_prefix_length(cidr: str) -> int | None:
        """Extract the prefix length from a CIDR notation string."""
        try:
            parts = cidr.split("/")
            if len(parts) == 2:
                return int(parts[1])
        except (ValueError, IndexError):
            pass
        return None
