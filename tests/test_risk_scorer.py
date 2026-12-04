"""Tests for risk scoring engine."""

from cloud_audit.models import AuditCategory, AuditResult, AuditSummary, Finding, Severity
from cloud_audit.risk_scorer import (
    ResourceRisk,
    RiskReport,
    _exposure_multiplier,
    _grade_from_score,
    format_risk_report,
    score_findings,
)


def _make_finding(
    finding_id="sg-unrestricted-ssh",
    severity=Severity.HIGH,
    resource="sg-12345",
    title="Unrestricted SSH access",
    category=AuditCategory.SECURITY_GROUP,
):
    return Finding(
        finding_id=finding_id,
        title=title,
        severity=severity,
        resource=resource,
        category=category,
        description="Test finding",
        remediation="Fix it",
    )


def _make_summary(findings):
    result = AuditResult(module_name="test", category=AuditCategory.GENERAL, findings=findings)
    summary = AuditSummary(account_id="123456789012", region="us-east-1")
    summary.results.append(result)
    return summary


def test_grade_from_score_a():
    assert _grade_from_score(3) == "A"


def test_grade_from_score_b():
    assert _grade_from_score(10) == "B"


def test_grade_from_score_c():
    assert _grade_from_score(25) == "C"


def test_grade_from_score_d():
    assert _grade_from_score(40) == "D"


def test_grade_from_score_f():
    assert _grade_from_score(60) == "F"


def test_exposure_multiplier_ssh():
    finding = _make_finding(finding_id="sg-unrestricted-ssh")
    assert _exposure_multiplier(finding) == 1.8


def test_exposure_multiplier_root_key():
    finding = _make_finding(finding_id="iam-root-access-key")
    assert _exposure_multiplier(finding) == 2.0


def test_exposure_multiplier_default():
    finding = _make_finding(finding_id="some-other-check")
    assert _exposure_multiplier(finding) == 1.0


def test_score_findings_empty():
    summary = _make_summary([])
    report = score_findings(summary)
    assert report.total_risk_score == 0
    assert report.grade == "A"


def test_score_findings_single():
    findings = [_make_finding(severity=Severity.HIGH)]
    summary = _make_summary(findings)
    report = score_findings(summary)
    assert report.total_risk_score > 0
    assert len(report.resource_risks) == 1


def test_score_findings_multiple_resources():
    findings = [
        _make_finding(resource="sg-111", severity=Severity.CRITICAL),
        _make_finding(resource="sg-222", severity=Severity.LOW),
    ]
    summary = _make_summary(findings)
    report = score_findings(summary)
    assert len(report.resource_risks) == 2
    assert report.resource_risks[0].weighted_score > report.resource_risks[1].weighted_score


def test_score_findings_top_risks():
    findings = [
        _make_finding(resource=f"r{i}", severity=Severity.MEDIUM)
        for i in range(15)
    ]
    summary = _make_summary(findings)
    report = score_findings(summary)
    assert len(report.top_risks) <= 10


def test_risk_report_risk_level():
    report = RiskReport(total_risk_score=90)
    assert report.risk_level == "CRITICAL"

    report.total_risk_score = 50
    assert report.risk_level == "HIGH"

    report.total_risk_score = 5
    assert report.risk_level == "MINIMAL"


def test_format_risk_report():
    findings = [_make_finding(severity=Severity.HIGH)]
    summary = _make_summary(findings)
    report = score_findings(summary)
    text = format_risk_report(report)
    assert "RISK ASSESSMENT" in text
    assert "Grade" in text
