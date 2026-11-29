"""Tests for audit exporter."""

from __future__ import annotations

import json
import os
import tempfile

from cloud_audit.exporter import AuditExporter
from cloud_audit.models import AuditSummary


class TestExporter:
    def test_to_json(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        output = exporter.to_json()
        data = json.loads(output)
        assert "metadata" in data
        assert "findings" in data
        assert data["metadata"]["mock_mode"] is True

    def test_json_has_findings(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        data = json.loads(exporter.to_json())
        assert len(data["findings"]) > 0

    def test_json_finding_structure(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        data = json.loads(exporter.to_json())
        finding = data["findings"][0]
        assert "finding_id" in finding
        assert "severity" in finding
        assert "remediation" in finding
        assert "cis_controls" in finding

    def test_to_csv(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        output = exporter.to_csv()
        lines = output.strip().split("\n")
        assert len(lines) > 1  # Header + data
        header = lines[0]
        assert "Finding ID" in header
        assert "Severity" in header

    def test_to_json_file(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            filepath = f.name
        try:
            exporter.to_json_file(filepath)
            with open(filepath, encoding="utf-8") as f:
                data = json.load(f)
            assert len(data["findings"]) > 0
        finally:
            os.unlink(filepath)

    def test_to_csv_file(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as f:
            filepath = f.name
        try:
            exporter.to_csv_file(filepath)
            with open(filepath, encoding="utf-8") as f:
                content = f.read()
            assert "Finding ID" in content
        finally:
            os.unlink(filepath)

    def test_summary_by_severity(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        data = json.loads(exporter.to_json())
        by_sev = data["summary"]["by_severity"]
        assert "CRITICAL" in by_sev
        assert "HIGH" in by_sev

    def test_audit_modules_in_json(self, full_audit_summary: AuditSummary) -> None:
        exporter = AuditExporter(full_audit_summary)
        data = json.loads(exporter.to_json())
        assert len(data["audit_modules"]) == 4
