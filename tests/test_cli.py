"""Tests for CLI interface."""

from __future__ import annotations

import os
import tempfile

from cloud_audit.cli import (
    create_parser,
    main,
    run_cloudtrail_audit,
    run_full_audit,
    run_iam_audit,
    run_s3_audit,
    run_sg_audit,
)


class TestCLI:
    def test_create_parser(self) -> None:
        parser = create_parser()
        assert parser is not None
        assert parser.prog == "cloud-audit"

    def test_parser_version(self) -> None:
        parser = create_parser()
        # Version action exits, so we just verify it was added
        all_options = [
            opt for a in parser._actions for opt in a.option_strings
        ]
        assert "--version" in all_options

    def test_main_no_command(self) -> None:
        result = main([])
        assert result == 0

    def test_run_iam_audit_mock(self) -> None:
        result = run_iam_audit(mock=True)
        assert result.module_name == "IAM Auditor"
        assert result.checks_performed > 0

    def test_run_s3_audit_mock(self) -> None:
        result = run_s3_audit(mock=True)
        assert result.module_name == "S3 Auditor"

    def test_run_sg_audit_mock(self) -> None:
        result = run_sg_audit(mock=True)
        assert result.module_name == "Security Group Auditor"

    def test_run_cloudtrail_audit_mock(self) -> None:
        result = run_cloudtrail_audit(mock=True)
        assert result.module_name == "CloudTrail Auditor"

    def test_run_full_audit(self) -> None:
        summary = run_full_audit(mock=True)
        assert len(summary.results) == 4
        assert summary.total_findings > 0

    def test_main_audit_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result = main(["--output-dir", tmpdir, "audit", "--format", "all"])
            assert result == 0
            assert os.path.exists(os.path.join(tmpdir, "audit-report.html"))
            assert os.path.exists(os.path.join(tmpdir, "audit-findings.json"))
            assert os.path.exists(os.path.join(tmpdir, "audit-findings.csv"))

    def test_main_iam_command(self) -> None:
        result = main(["iam"])
        assert result == 0

    def test_main_s3_command(self) -> None:
        result = main(["s3"])
        assert result == 0

    def test_main_sg_command(self) -> None:
        result = main(["sg"])
        assert result == 0

    def test_main_cloudtrail_command(self) -> None:
        result = main(["cloudtrail"])
        assert result == 0

    def test_main_report_command(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            result = main(["--output-dir", tmpdir, "report", "--format", "json"])
            assert result == 0
            assert os.path.exists(os.path.join(tmpdir, "audit-findings.json"))
