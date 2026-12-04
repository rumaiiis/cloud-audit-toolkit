"""CLI interface for Cloud Audit Toolkit using argparse subcommands."""

from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from cloud_audit import __version__
from cloud_audit.cis_mapper import CISMapper
from cloud_audit.cloudtrail_auditor import CloudTrailAuditor
from cloud_audit.compliance import get_all_frameworks, map_compliance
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
from cloud_audit.remediation import export_remediation_scripts, generate_all_scripts
from cloud_audit.reporter import generate_html_report
from cloud_audit.s3_auditor import S3Auditor
from cloud_audit.sg_auditor import SGAuditor
from cloud_audit.drift import (
    detect_drift,
    format_drift_report,
    load_baseline,
    save_baseline,
)
from cloud_audit.executive_summary import generate_executive_html
from cloud_audit.risk_scorer import format_risk_report, score_findings
from cloud_audit.trending import (
    diff_runs,
    get_latest_two_runs,
    get_run_findings,
    get_trend_data,
    save_audit_run,
)


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cloud-audit",
        description="Cloud Audit Toolkit -- AWS security audit with CIS Benchmark mapping",
        epilog=(
            "examples:\n"
            "  cloud-audit audit                        Run full audit (mock mode)\n"
            "  cloud-audit audit --format all            HTML + JSON + CSV output\n"
            "  cloud-audit audit --compliance CIS,NIST   Map to compliance frameworks\n"
            "  cloud-audit audit --remediation            Generate fix scripts\n"
            "  cloud-audit diff                          Compare last two audit runs\n"
            "  cloud-audit trend                         Show severity trend history\n"
            "  cloud-audit risk --exec-summary            Risk assessment + executive HTML\n"
            "  cloud-audit iam                           IAM checks only\n"
            "  cloud-audit sg                            Security group checks only\n"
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
    parser.add_argument(
        "--db",
        type=str,
        default="audit_history.db",
        help="SQLite database path for trending data",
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
    audit_parser.add_argument(
        "--compliance",
        type=str,
        default=None,
        help="Compliance frameworks to map (comma-separated: CIS,NIST,ISO27001)",
    )
    audit_parser.add_argument(
        "--remediation",
        action="store_true",
        help="Generate remediation scripts alongside report",
    )
    audit_parser.add_argument(
        "--save-trend",
        action="store_true",
        default=True,
        help="Save results to trending database (default: enabled)",
    )

    # iam -- IAM checks only
    subparsers.add_parser("iam", help="Run IAM security checks")

    # s3 -- S3 checks only
    subparsers.add_parser("s3", help="Run S3 bucket security checks")

    # sg -- security group checks only
    subparsers.add_parser("sg", help="Run security group checks")

    # cloudtrail -- CloudTrail checks only
    subparsers.add_parser("cloudtrail", help="Run CloudTrail checks")

    # diff -- compare two audit runs
    diff_parser = subparsers.add_parser("diff", help="Compare last two audit snapshots")
    diff_parser.add_argument(
        "--run-a",
        type=int,
        default=None,
        help="First run ID (default: second-latest)",
    )
    diff_parser.add_argument(
        "--run-b",
        type=int,
        default=None,
        help="Second run ID (default: latest)",
    )

    # trend -- show severity trending
    trend_parser = subparsers.add_parser("trend", help="Show severity trend over time")
    trend_parser.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Number of recent runs to display (default: 20)",
    )

    # report -- generate report from previous audit
    report_parser = subparsers.add_parser("report", help="Generate audit report")
    report_parser.add_argument(
        "--format",
        choices=["html", "json", "csv", "all"],
        default="html",
        help="Report format (default: html)",
    )

    # baseline -- save current state as drift baseline
    baseline_parser = subparsers.add_parser("baseline", help="Save current audit as drift baseline")
    baseline_parser.add_argument(
        "--file",
        type=str,
        default="baseline.json",
        help="Baseline output file (default: baseline.json)",
    )

    # risk -- risk scoring
    risk_parser = subparsers.add_parser("risk", help="Run risk assessment with weighted scoring")
    risk_parser.add_argument(
        "--exec-summary",
        action="store_true",
        help="Also generate one-page executive HTML summary",
    )

    # drift -- compare current state against baseline
    drift_parser = subparsers.add_parser("drift", help="Detect config drift against baseline")
    drift_parser.add_argument(
        "--baseline",
        type=str,
        default="baseline.json",
        help="Baseline file to compare against (default: baseline.json)",
    )
    drift_parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    return parser


def run_iam_audit(mock: bool = True) -> AuditResult:
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    users = get_mock_iam_users()
    policies = get_mock_iam_policies()
    auditor = IAMAuditor(users=users, policies=policies)
    return auditor.audit()


def run_s3_audit(mock: bool = True) -> AuditResult:
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    buckets = get_mock_s3_buckets()
    auditor = S3Auditor(buckets=buckets)
    return auditor.audit()


def run_sg_audit(mock: bool = True) -> AuditResult:
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    groups = get_mock_security_groups()
    auditor = SGAuditor(security_groups=groups)
    return auditor.audit()


def run_cloudtrail_audit(mock: bool = True) -> AuditResult:
    if not mock:
        print("[!] Live mode requires boto3 and AWS credentials.")
        print("[*] Falling back to mock mode.")

    trails = get_mock_cloudtrail_configs()
    auditor = CloudTrailAuditor(trails=trails)
    return auditor.audit()


def run_full_audit(mock: bool = True) -> AuditSummary:
    summary = AuditSummary(
        start_time=datetime.utcnow(),
        mock_mode=mock,
    )

    print("[*] Starting full security audit...")
    print(f"[*] Mode: {'Mock/Demo' if mock else 'Live'}")
    print()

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

    mapper = CISMapper()
    mapper.enrich_findings(summary)

    summary.end_time = datetime.utcnow()

    print()
    print_summary(summary)

    return summary


def print_summary(summary: AuditSummary) -> None:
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


def print_compliance_results(
    summary: AuditSummary,
    frameworks: list[str],
) -> None:
    results = map_compliance(summary, frameworks)

    print()
    print("=" * 60)
    print("  COMPLIANCE MAPPING")
    print("=" * 60)

    for fw, cr in results.items():
        print(f"\n  {fw} -- Score: {cr.score:.1f}%")
        print(f"    Passing: {cr.passing_controls} | Failing: {cr.failing_controls} | Not Assessed: {cr.not_assessed}")

        if cr.failing_controls > 0:
            from cloud_audit.compliance import FRAMEWORK_CONTROLS
            controls = {c.control_id: c for c in FRAMEWORK_CONTROLS.get(fw, [])}
            print(f"    Failing controls:")
            for ctrl_id, status in cr.control_results.items():
                if status == "FAIL":
                    ctrl = controls.get(ctrl_id)
                    title = ctrl.title if ctrl else "Unknown"
                    print(f"      {ctrl_id}: {title}")

    print("=" * 60)


def print_findings(result: AuditResult) -> None:
    mapper = CISMapper()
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


def handle_diff(args) -> None:
    run_a_id = args.run_a
    run_b_id = args.run_b

    if run_a_id is None or run_b_id is None:
        latest, prev = get_latest_two_runs(args.db)
        if latest is None:
            print("[!] No audit runs found. Run 'cloud-audit audit' first.")
            return
        if prev is None:
            print("[!] Need at least 2 audit runs to diff. Run another audit.")
            return
        if run_b_id is None:
            run_b_id = latest
        if run_a_id is None:
            run_a_id = prev

    findings_a = get_run_findings(run_a_id, args.db)
    findings_b = get_run_findings(run_b_id, args.db)

    if not findings_a and not findings_b:
        print("[!] Could not load findings for the specified runs.")
        return

    result = diff_runs(findings_a, findings_b)

    print("=" * 60)
    print(f"  AUDIT DIFF: Run #{run_a_id} -> Run #{run_b_id}")
    print("=" * 60)
    print(f"  New findings:        {result['summary']['new_count']}")
    print(f"  Resolved findings:   {result['summary']['resolved_count']}")
    print(f"  Persistent findings: {result['summary']['persistent_count']}")
    print(f"  Net change:          {result['summary']['net_change']:+d}")
    print()

    if result["new"]:
        print("  NEW:")
        for f in result["new"]:
            print(f"    [{f['severity']}] {f['title']}")
            print(f"      Resource: {f['resource']}")

    if result["resolved"]:
        print("\n  RESOLVED:")
        for f in result["resolved"]:
            print(f"    [{f['severity']}] {f['title']}")

    print("=" * 60)


def handle_trend(args) -> None:
    data = get_trend_data(args.db, limit=args.limit)
    if not data:
        print("[!] No trending data. Run 'cloud-audit audit' to build history.")
        return

    print("=" * 70)
    print("  SEVERITY TREND")
    print("=" * 70)
    print(f"  {'Date':20s} {'Total':>6s} {'Crit':>6s} {'High':>6s} {'Med':>6s} {'Low':>6s} {'Info':>6s}")
    print("  " + "-" * 62)

    for row in data:
        date_str = row["run_time"][:16].replace("T", " ")
        print(
            f"  {date_str:20s} "
            f"{row['total_findings']:6d} "
            f"{row['critical']:6d} "
            f"{row['high']:6d} "
            f"{row['medium']:6d} "
            f"{row['low']:6d} "
            f"{row['info']:6d}"
        )

    print("=" * 70)

    if len(data) >= 2:
        first = data[0]
        last = data[-1]
        delta = last["total_findings"] - first["total_findings"]
        direction = "increased" if delta > 0 else "decreased" if delta < 0 else "unchanged"
        print(f"\n  Trend: {direction} by {abs(delta)} findings over {len(data)} runs")


def export_results(
    summary: AuditSummary,
    output_format: str,
    output_dir: str,
    compliance_frameworks: list[str] | None = None,
) -> None:
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    exporter = AuditExporter(summary)

    if output_format in ("html", "all"):
        html_file = output_path / "audit-report.html"
        html_content = generate_html_report(summary, compliance_frameworks=compliance_frameworks)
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
    parser = create_parser()
    args = parser.parse_args(argv)

    if not args.command:
        parser.print_help()
        return 0

    mock = args.mock

    if args.command == "audit":
        summary = run_full_audit(mock=mock)

        compliance_frameworks = None
        if args.compliance:
            compliance_frameworks = [f.strip() for f in args.compliance.split(",")]
            print_compliance_results(summary, compliance_frameworks)

        export_results(summary, args.format, args.output_dir, compliance_frameworks)

        if args.remediation:
            rem_path = Path(args.output_dir) / "remediation.sh"
            export_remediation_scripts(summary, str(rem_path))
            scripts = generate_all_scripts(summary)
            print(f"[+] Remediation scripts ({len(scripts)} fixes): {rem_path}")

        risk_report = score_findings(summary)
        print(f"\n  Risk Grade: {risk_report.grade} ({risk_report.risk_level}) "
              f"-- Score: {risk_report.total_risk_score:.1f}")

        if args.save_trend:
            run_id = save_audit_run(summary, args.db)
            print(f"[+] Saved to trending database (run #{run_id})")

    elif args.command == "diff":
        handle_diff(args)

    elif args.command == "trend":
        handle_trend(args)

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

    elif args.command == "baseline":
        summary = run_full_audit(mock=mock)
        all_results = []
        for result in [summary.iam, summary.s3, summary.sg, summary.cloudtrail]:
            all_results.extend(result.findings)
        path = save_baseline(all_results, args.file)
        print(f"[+] Baseline saved: {path} ({len(all_results)} findings)")

    elif args.command == "risk":
        summary = run_full_audit(mock=mock)
        risk_report = score_findings(summary)
        print(format_risk_report(risk_report))
        if args.exec_summary:
            out = Path(args.output_dir) / "executive-summary.html"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(
                generate_executive_html(summary, risk_report), encoding="utf-8"
            )
            print(f"[+] Executive summary: {out}")

    elif args.command == "drift":
        baseline_path = Path(args.baseline)
        if not baseline_path.exists():
            print(f"[!] Baseline file not found: {baseline_path}")
            print("[*] Run 'cloud-audit baseline' first to create one.")
            return 1
        baseline_data = load_baseline(str(baseline_path))
        summary = run_full_audit(mock=mock)
        all_results = []
        for result in [summary.iam, summary.s3, summary.sg, summary.cloudtrail]:
            all_results.extend(result.findings)
        report = detect_drift(baseline_data, all_results)
        if args.format == "json":
            import json
            print(json.dumps(report.to_dict(), indent=2))
        else:
            print(format_drift_report(report))

    return 0


if __name__ == "__main__":
    sys.exit(main())
