"""Export audit findings to CSV and JSON formats."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime
from typing import Any

from cloud_audit.models import AuditSummary, Finding


class AuditExporter:
    """Exports audit findings to various formats."""

    def __init__(self, summary: AuditSummary) -> None:
        self.summary = summary

    def to_json(self, indent: int = 2) -> str:
        """Export findings to JSON format."""
        data = self._build_export_data()
        return json.dumps(data, indent=indent, default=str)

    def to_csv(self) -> str:
        """Export findings to CSV format."""
        output = io.StringIO()
        writer = csv.writer(output)

        # Header row
        writer.writerow([
            "Finding ID",
            "Title",
            "Severity",
            "Category",
            "Resource",
            "Description",
            "Remediation",
            "CIS Controls",
            "Timestamp",
        ])

        # Data rows
        for finding in self.summary.all_findings:
            cis_ids = ", ".join(finding.cis_control_ids)
            writer.writerow([
                finding.finding_id,
                finding.title,
                finding.severity.value,
                finding.category.value,
                finding.resource,
                finding.description,
                finding.remediation,
                cis_ids,
                finding.timestamp.isoformat(),
            ])

        return output.getvalue()

    def to_json_file(self, filepath: str) -> None:
        """Write JSON export to a file."""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(self.to_json())

    def to_csv_file(self, filepath: str) -> None:
        """Write CSV export to a file."""
        with open(filepath, "w", encoding="utf-8", newline="") as f:
            f.write(self.to_csv())

    def _build_export_data(self) -> dict[str, Any]:
        """Build the full export data structure."""
        return {
            "metadata": {
                "tool": "Cloud Audit Toolkit",
                "version": "1.0.0",
                "account_id": self.summary.account_id,
                "region": self.summary.region,
                "mock_mode": self.summary.mock_mode,
                "generated_at": datetime.utcnow().isoformat(),
                "total_findings": self.summary.total_findings,
                "total_checks": self.summary.total_checks,
                "checks_passed": self.summary.total_passed,
            },
            "summary": {
                "by_severity": {
                    severity.value: len(findings)
                    for severity, findings
                    in self.summary.findings_by_severity.items()
                },
                "by_category": self._count_by_category(),
            },
            "findings": [
                self._finding_to_dict(f) for f in self.summary.all_findings
            ],
            "audit_modules": [
                {
                    "module_name": r.module_name,
                    "category": r.category.value,
                    "checks_performed": r.checks_performed,
                    "checks_passed": r.checks_passed,
                    "findings_count": len(r.findings),
                    "duration_seconds": r.duration_seconds,
                }
                for r in self.summary.results
            ],
        }

    def _count_by_category(self) -> dict[str, int]:
        """Count findings by category."""
        counts: dict[str, int] = {}
        for result in self.summary.results:
            cat = result.category.value
            counts[cat] = counts.get(cat, 0) + len(result.findings)
        return counts

    @staticmethod
    def _finding_to_dict(finding: Finding) -> dict[str, Any]:
        """Convert a Finding to a dictionary."""
        return {
            "finding_id": finding.finding_id,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity.value,
            "category": finding.category.value,
            "resource": finding.resource,
            "remediation": finding.remediation,
            "cis_controls": [
                {
                    "control_id": c.control_id,
                    "title": c.title,
                    "section": c.section,
                }
                for c in finding.cis_controls
            ],
            "metadata": finding.metadata,
            "timestamp": finding.timestamp.isoformat(),
        }
