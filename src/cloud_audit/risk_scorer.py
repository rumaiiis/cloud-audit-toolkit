"""Risk scoring engine -- calculates weighted risk per resource and account."""

from __future__ import annotations

from dataclasses import dataclass, field

from cloud_audit.models import AuditSummary, Finding, Severity


SEVERITY_WEIGHTS: dict[Severity, float] = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.0,
    Severity.MEDIUM: 4.0,
    Severity.LOW: 1.5,
    Severity.INFO: 0.5,
}

EXPOSURE_MULTIPLIERS: dict[str, float] = {
    "s3-public": 2.0,
    "sg-unrestricted-all": 2.5,
    "sg-unrestricted-ssh": 1.8,
    "sg-unrestricted-rdp": 1.8,
    "iam-root-access-key": 2.0,
    "iam-admin-policy": 1.5,
    "iam-wildcard": 1.3,
    "cloudtrail-not-multiregion": 1.2,
}


@dataclass
class ResourceRisk:
    resource: str
    findings: list[Finding] = field(default_factory=list)
    raw_score: float = 0.0
    weighted_score: float = 0.0
    grade: str = "A"

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def worst_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return min(self.findings, key=lambda f: list(Severity).index(f.severity)).severity


@dataclass
class RiskReport:
    total_risk_score: float = 0.0
    grade: str = "A"
    resource_risks: list[ResourceRisk] = field(default_factory=list)
    category_scores: dict[str, float] = field(default_factory=dict)
    top_risks: list[Finding] = field(default_factory=list)

    @property
    def risk_level(self) -> str:
        if self.total_risk_score >= 80:
            return "CRITICAL"
        if self.total_risk_score >= 50:
            return "HIGH"
        if self.total_risk_score >= 25:
            return "MODERATE"
        if self.total_risk_score >= 10:
            return "LOW"
        return "MINIMAL"


def _exposure_multiplier(finding: Finding) -> float:
    fid = finding.finding_id.lower()
    for pattern, mult in EXPOSURE_MULTIPLIERS.items():
        if pattern in fid:
            return mult
    return 1.0


def _grade_from_score(score: float) -> str:
    if score <= 5:
        return "A"
    if score <= 15:
        return "B"
    if score <= 30:
        return "C"
    if score <= 50:
        return "D"
    return "F"


def score_findings(summary: AuditSummary) -> RiskReport:
    report = RiskReport()
    resource_map: dict[str, ResourceRisk] = {}
    category_totals: dict[str, float] = {}

    for finding in summary.all_findings:
        base = SEVERITY_WEIGHTS.get(finding.severity, 1.0)
        multiplier = _exposure_multiplier(finding)
        weighted = base * multiplier

        if finding.resource not in resource_map:
            resource_map[finding.resource] = ResourceRisk(resource=finding.resource)

        rr = resource_map[finding.resource]
        rr.findings.append(finding)
        rr.raw_score += base
        rr.weighted_score += weighted

        cat = finding.category.value
        category_totals[cat] = category_totals.get(cat, 0.0) + weighted

        report.total_risk_score += weighted

    for rr in resource_map.values():
        rr.grade = _grade_from_score(rr.weighted_score)

    report.resource_risks = sorted(
        resource_map.values(), key=lambda r: r.weighted_score, reverse=True
    )
    report.category_scores = category_totals
    report.grade = _grade_from_score(report.total_risk_score)

    scored = [(f, SEVERITY_WEIGHTS.get(f.severity, 1.0) * _exposure_multiplier(f))
              for f in summary.all_findings]
    scored.sort(key=lambda x: x[1], reverse=True)
    report.top_risks = [f for f, _ in scored[:10]]

    return report


def format_risk_report(report: RiskReport) -> str:
    lines = [
        "=" * 60,
        "  RISK ASSESSMENT",
        "=" * 60,
        f"  Overall Score: {report.total_risk_score:.1f} ({report.risk_level})",
        f"  Grade: {report.grade}",
        "",
        "  Risk by Category:",
    ]

    for cat, score in sorted(report.category_scores.items(), key=lambda x: -x[1]):
        lines.append(f"    {cat:20s} {score:6.1f}")

    lines.append("")
    lines.append("  Top Risk Resources:")

    for rr in report.resource_risks[:8]:
        lines.append(
            f"    [{rr.grade}] {rr.resource:40s} "
            f"score={rr.weighted_score:.1f}  "
            f"findings={rr.finding_count}"
        )

    lines.append("=" * 60)
    return "\n".join(lines)
