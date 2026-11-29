"""Tests for HTML report generator."""

from __future__ import annotations

from cloud_audit.models import AuditSummary
from cloud_audit.reporter import generate_html_report


class TestReporter:
    def test_generates_html(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert html.startswith("<!DOCTYPE html>")
        assert "</html>" in html

    def test_contains_title(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "Cloud Security Audit Report" in html

    def test_contains_account_id(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "123456789012" in html

    def test_contains_severity_sections(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "CRITICAL" in html
        assert "HIGH" in html

    def test_contains_cis_table(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "CIS AWS Foundations Benchmark" in html
        assert "FAIL" in html
        assert "PASS" in html

    def test_contains_remediation(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "Remediation" in html

    def test_dark_theme_styles(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "#0d1117" in html  # Dark background
        assert "#e6edf3" in html  # Light text

    def test_contains_mock_mode_note(self, full_audit_summary: AuditSummary) -> None:
        html = generate_html_report(full_audit_summary)
        assert "Mock" in html
