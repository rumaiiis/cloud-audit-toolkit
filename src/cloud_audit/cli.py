"""CLI interface for Cloud Audit Toolkit using argparse subcommands."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from cloud_audit import __version__
from cloud_audit.cis_mapper import CISMapper
from cloud_audit.cloudtrail_auditor import CloudTrailAuditor
from cloud_audit.exporter import AuditExporter
from cloud_audit.iam_auditor import IAMAuditor
from cloud_audit.mock_data import (
    get_mock_cloudtrail_configs,
    get_mock_iam_policies,
    get_mock_iam_users,
    get_mock_s3_buckets,
    get_mock_security_groups,
)
from cloud_audit.models import AuditResult, AuditSummary, Severity
from cloud_audit.reporter import generate_html_report
from cloud_audit.s3_auditor import S3Auditor
from cloud_audit.sg_auditor import SGAuditor


def create_parser() -> argparse.ArgumentParser:
    """Create the argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="cloud-audit",
        description="Cloud Audit Toolkit -- AWS security audit with CIS Benchmark mapping",
        epilog=(
            "examples:\n"
            "  cloud-audit audit                   Run full audit (mock mode)\n"
            "  cloud-audit audit --format all       HTML + JSON + CSV output\n"
            "  cloud-audit iam                      IAM checks only\n"
            "  cloud-audit sg                       Security group checks only\n"
            "  cloud-audit audit --output-dir ./out Save reports to ./out/\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"cloud-audit {__version__}",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        default=True,
        help="Use mock/synthetic data (default: enabled)",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default=".",
        help="Output directory for reports (default: current directory)",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # audit -- run all checks
    audit_parser = subparsers.add_parser("audit", help="Run full security audit")
    audit_parser.add_argument(
        "--format",
        choices=["html", "json", "csv", "all"],
        default="html",
        help="Output format (default: html)",
    )

    # iam -- IAM checks only
    subparsers.add_parser("iam", help="Run IAM security checks")

    # s3 -- S3 checks only
    subparsers.add_parser("s3", help="Run S3 bucket security checks")

    # sg -- security group checks only
    subparsers.add_parser("sg", help="Run security group checks")

    # cloudtrail -- CloudTrail checks only
    subparsers.add_parser("cloudtrail", help="Run CloudTrail checks")

    # report -- generate report from previous audit
    report_parser = subparsers.add_parser("report", help="Generate audit report")
    report_parser.add_argument(
        "--format",
        choices=["html", "json", "csv", "all"],
        default="html",
        help="Report format (default: html)",
    )

    return parser


def run_iam_audit(mock: bool = True) -> AuditResult:
    """Run IAM audit checks."""
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    users = get_mock_iam_users()
    policies = get_mock_iam_policies()
    auditor = IAMAuditor(users=users, policies=policies)
    return auditor.audit()


def run_s3_audit(mock: bool = True) -> AuditResult:
    """Run S3 audit checks."""
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    buckets = get_mock_s3_buckets()
    auditor = S3Auditor(buckets=buckets)
    return auditor.audit()


def run_sg_audit(mock: bool = True) -> AuditResult:
    """Run security group audit checks."""
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    groups = get_mock_security_groups()
    auditor = SGAuditor(security_groups=groups)
    return auditor.audit()


def run_cloudtrail_audit(mock: bool = True) -> AuditResult:
    """Run CloudTrail audit checks."""
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    trails = get_mock_cloudtrail_configs()
    auditor = CloudTrailAuditor(trails=trails)
    return auditor.audit()


def run_full_audit(mock: bool = True) -> AuditSummary:
    """Run all audit modules and return a summary."""
    summary = AuditSummary(
        start_time=datetime.utcnow(),
        mock_mode=mock,
    )

    print("[*] Starting full security audit...")
    print(f"[*] Mode: {'Mock/Demo' if mock else 'Live'}")
    print()

    # Run all audit modules
    modules = [
        ("IAM", run_iam_audit),
        ("S3", run_s3_audit),
        ("Security Groups", run_sg_audit),
        ("CloudTrail", run_cloudtrail_audit),
    ]

    for name, audit_func in modules:
        print(f"[*] Running {name} audit...")
        result = audit_func(mock=mock)
        summary.results.append(result)
        print(
            f"    Checks: {result.checks_performed} | "
            f"Passed: {result.checks_passed} | "
            f"Findings: {len(result.findings)}"
        )

    # Map CIS controls
    mapper = CISMapper()
    mapper.enrich_findings(summary)

    summary.end_time = datetime.utcnow()

    print()
    print_summary(summary)

    return summary


def print_summary(summary: AuditSummary) -> None:
    """Print a text summary of the audit."""
    print("=" * 60)
    print("  AUDIT SUMMARY")
    print("=" * 60)
    print(f"  Total Findings: {summary.total_findings}")
    print(f"  Total Checks:   {summary.total_checks}")
    print(f"  Checks Passed:  {summary.total_passed}")
    print()

    for severity in Severity:
        count = len(summary.findings_by_severity[severity])
        if count > 0:
            print(f"  {severity.value:10s}: {count}")

    print("=" * 60)


def print_findings(result: AuditResult) -> None:
    """Print findings from a single audit module."""
    mapper = CISMapper()

    # Create a temporary summary to map CIS controls
    temp_summary = AuditSummary(results=[result])
    mapper.enrich_findings(temp_summary)

    print(f"\n{'=' * 60}")
    print(f"  {result.module_name} Results")
    print(f"{'=' * 60}")
    print(f"  Checks: {result.checks_performed} | Passed: {result.checks_passed}")
    print(f"  Findings: {len(result.findings)}")
    print()

    for finding in result.findings:
        severity_str = finding.severity.value
        print(f"  [{severity_str}] {finding.title}")
        print(f"    ID: {finding.finding_id}")
        print(f"    Resource: {finding.resource}")
        print(f"    {finding.description}")
        if finding.cis_controls:
            cis_str = ", ".join(
                f"CIS {c.control_id}" for c in finding.cis_controls
            )
            print(f"    CIS Controls: {cis_str}")
        print(f"    Remediation: {finding.remediation}")
        print()


def export_results(
    summary: AuditSummary,
    output_format: str,
    output_dir: str,
) -> None:
    """Export audit results in the specified format."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    exporter = AuditExporter(summary)

    if output_format in ("html", "all"):
        html_file = output_path / "audit-report.html"
        html_content = generate_html_report(summary)
        html_file.write_text(html_content, encoding="utf-8")
        print(f"[+] HTML report: {html_file}")

    if output_format in ("json", "all"):
        json_file = output_path / "audit-findings.json"
        exporter.to_json_file(str(json_file))
        print(f"[+] JSON export: {json_file}")

    if output_format in ("csv", "all"):
        csv_file = output_path / "audit-findings.csv"
        exporter.to_csv_file(str(csv_file))
        print(f"[+] CSV export: {csv_file}")


def main(argv: list[str] | None = None) -> int:
    """Main entry point for the CLI."""
    parser = create_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    mock = args.mock

    if args.command == "audit":
        summary = run_full_audit(mock=mock)
        export_results(summary, args.format, args.output_dir)

    elif args.command == "iam":
        result = run_iam_audit(mock=mock)
        print_findings(result)

    elif args.command == "s3":
        result = run_s3_audit(mock=mock)
        print_findings(result)

    elif args.command == "sg":
        result = run_sg_audit(mock=mock)
        print_findings(result)

    elif args.command == "cloudtrail":
        result = run_cloudtrail_audit(mock=mock)
        print_findings(result)

    elif args.command == "report":
        summary = run_full_audit(mock=mock)
        export_results(summary, args.format, args.output_dir)

    return 0


if __name__ == "__main__":
    sys.exit(main())
