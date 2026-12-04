"""HTML report generator with dark theme for audit findings."""

from __future__ import annotations

import html
from datetime import datetime

from cloud_audit.charts import cis_gauge_svg, service_bar_svg, severity_pie_svg
from cloud_audit.cis_mapper import CISMapper
from cloud_audit.models import AuditSummary, Finding, Severity


SEVERITY_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#ff4444",
    Severity.HIGH: "#ff8800",
    Severity.MEDIUM: "#ffcc00",
    Severity.LOW: "#44aaff",
    Severity.INFO: "#888888",
}

SEVERITY_BG_COLORS: dict[Severity, str] = {
    Severity.CRITICAL: "#3d1111",
    Severity.HIGH: "#3d2211",
    Severity.MEDIUM: "#3d3311",
    Severity.LOW: "#11223d",
    Severity.INFO: "#222222",
}


def _esc(text: str) -> str:
    """Escape HTML special characters."""
    return html.escape(str(text))


def generate_html_report(
    summary: AuditSummary,
    compliance_frameworks: list[str] | None = None,
) -> str:
    """Generate a dark-themed HTML report from audit summary."""
    mapper = CISMapper()
    failing_controls = mapper.get_failing_controls(summary)
    passing_controls = mapper.get_passing_controls(summary)
    severity_counts = {s: len(f) for s, f in summary.findings_by_severity.items()}

    report_time = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    sections = [
        _build_header(summary, report_time),
        _build_style(),
        _build_body_open(),
        _build_title_section(summary, report_time),
        _build_summary_cards(severity_counts, summary),
        _build_findings_section(summary),
        _build_cis_section(failing_controls, passing_controls),
    ]

    if compliance_frameworks:
        sections.append(_build_compliance_section(summary, compliance_frameworks))

    sections.extend([
        _build_audit_details(summary),
        _build_footer(),
        _build_body_close(),
    ])

    return "\n".join(sections)


def _build_header(summary: AuditSummary, report_time: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cloud Audit Report -- {_esc(summary.account_id)}</title>"""


def _build_style() -> str:
    return """<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
    background: #0d1117;
    color: #e6edf3;
    line-height: 1.6;
    padding: 20px;
    max-width: 1200px;
    margin: 0 auto;
}
h1 { color: #58a6ff; font-size: 1.8em; margin-bottom: 8px; }
h2 { color: #58a6ff; font-size: 1.4em; margin: 30px 0 15px 0; border-bottom: 1px solid #30363d; padding-bottom: 8px; }
h3 { color: #c9d1d9; font-size: 1.1em; margin: 10px 0 5px 0; }
.subtitle { color: #8b949e; font-size: 0.9em; }
.summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin: 20px 0;
}
.summary-card {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px;
    text-align: center;
}
.summary-card .count {
    font-size: 2em;
    font-weight: bold;
    display: block;
}
.summary-card .label { color: #8b949e; font-size: 0.85em; }
.finding {
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 16px;
    margin: 10px 0;
    border-left: 4px solid;
}
.finding-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 8px;
}
.severity-badge {
    padding: 2px 10px;
    border-radius: 12px;
    font-size: 0.8em;
    font-weight: bold;
    color: #0d1117;
}
.finding-meta { color: #8b949e; font-size: 0.85em; margin: 4px 0; }
.finding-desc { margin: 8px 0; }
.remediation {
    background: #0d1117;
    border: 1px solid #30363d;
    border-radius: 4px;
    padding: 10px;
    margin-top: 8px;
    font-size: 0.9em;
}
.remediation-title { color: #3fb950; font-weight: bold; margin-bottom: 4px; }
.cis-tag {
    display: inline-block;
    background: #1f2937;
    border: 1px solid #374151;
    border-radius: 4px;
    padding: 1px 6px;
    font-size: 0.8em;
    color: #93c5fd;
    margin: 2px;
}
table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0;
}
th, td {
    padding: 8px 12px;
    text-align: left;
    border-bottom: 1px solid #30363d;
}
th { background: #161b22; color: #58a6ff; font-weight: 600; }
tr:hover { background: #161b22; }
.pass { color: #3fb950; }
.fail { color: #ff4444; }
.footer {
    margin-top: 40px;
    padding-top: 20px;
    border-top: 1px solid #30363d;
    color: #8b949e;
    font-size: 0.85em;
    text-align: center;
}
.filter-bar {
    margin: 15px 0;
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
}
.filter-btn {
    background: #21262d;
    border: 1px solid #30363d;
    color: #e6edf3;
    padding: 4px 12px;
    border-radius: 16px;
    cursor: pointer;
    font-size: 0.85em;
}
.filter-btn:hover { background: #30363d; }
.filter-btn.active { background: #1f6feb; border-color: #1f6feb; }
.section { margin: 20px 0; }
</style>"""


def _build_body_open() -> str:
    return "</head>\n<body>"


def _build_title_section(summary: AuditSummary, report_time: str) -> str:
    mode = "Mock/Demo Mode" if summary.mock_mode else "Live Mode"
    return f"""<h1>Cloud Security Audit Report</h1>
<p class="subtitle">
    Account: {_esc(summary.account_id)} | Region: {_esc(summary.region)} |
    Mode: {_esc(mode)} | Generated: {_esc(report_time)}
</p>"""


def _build_summary_cards(
    severity_counts: dict[Severity, int],
    summary: AuditSummary,
) -> str:
    cards = ['<div class="summary-grid">']

    # Total findings card
    cards.append(
        f'<div class="summary-card">'
        f'<span class="count" style="color: #58a6ff">{summary.total_findings}</span>'
        f'<span class="label">Total Findings</span></div>'
    )

    # Severity cards
    for severity in Severity:
        count = severity_counts.get(severity, 0)
        color = SEVERITY_COLORS[severity]
        cards.append(
            f'<div class="summary-card">'
            f'<span class="count" style="color: {color}">{count}</span>'
            f'<span class="label">{severity.value}</span></div>'
        )

    # Checks card
    cards.append(
        f'<div class="summary-card">'
        f'<span class="count" style="color: #3fb950">'
        f'{summary.total_passed}/{summary.total_checks}</span>'
        f'<span class="label">Checks Passed</span></div>'
    )

    cards.append("</div>")

    # Build charts
    gauge = cis_gauge_svg(summary.total_passed, summary.total_checks)

    sev_pie = severity_pie_svg([
        ("Critical", severity_counts.get(Severity.CRITICAL, 0), "#ff4444"),
        ("High", severity_counts.get(Severity.HIGH, 0), "#ff8800"),
        ("Medium", severity_counts.get(Severity.MEDIUM, 0), "#ffcc00"),
        ("Low", severity_counts.get(Severity.LOW, 0), "#44aaff"),
        ("Info", severity_counts.get(Severity.INFO, 0), "#888888"),
    ])

    svc_counts: dict[str, int] = {}
    svc_colors = {
        "IAM": "#58a6ff", "S3": "#3fb950",
        "Security Groups": "#d29922", "CloudTrail": "#a371f7",
    }
    for result in summary.results:
        label = result.category.value if hasattr(result.category, "value") else str(result.category)
        svc_counts[label] = svc_counts.get(label, 0) + len(result.findings)
    svc_bars = service_bar_svg([
        (svc, count, svc_colors.get(svc, "#888"))
        for svc, count in sorted(svc_counts.items(), key=lambda x: -x[1])
    ])

    cards.append(f"""
<div style="display:flex;gap:16px;flex-wrap:wrap;margin:20px 0;align-items:flex-start">
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;text-align:center">
        <div style="color:#8b949e;font-size:0.75rem;text-transform:uppercase;margin-bottom:8px">CIS Compliance Score</div>
        {gauge}
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px;text-align:center">
        <div style="color:#8b949e;font-size:0.75rem;text-transform:uppercase;margin-bottom:8px">Severity Distribution</div>
        {sev_pie}
    </div>
    <div style="background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px">
        <div style="color:#8b949e;font-size:0.75rem;text-transform:uppercase;margin-bottom:8px">Findings by Service</div>
        {svc_bars}
    </div>
</div>""")

    return "\n".join(cards)


def _build_findings_section(summary: AuditSummary) -> str:
    parts = ['<h2>Findings</h2>']

    # Group by severity
    for severity in Severity:
        findings = summary.findings_by_severity.get(severity, [])
        if not findings:
            continue

        color = SEVERITY_COLORS[severity]
        bg_color = SEVERITY_BG_COLORS[severity]
        parts.append(f'<div class="section">')
        parts.append(f'<h3>{severity.value} ({len(findings)})</h3>')

        for finding in findings:
            cis_tags = ""
            if finding.cis_controls:
                cis_tags = " ".join(
                    f'<span class="cis-tag">CIS {_esc(c.control_id)}</span>'
                    for c in finding.cis_controls
                )

            parts.append(
                f'<div class="finding" style="border-left-color: {color}; '
                f'background: {bg_color}">'
                f'<div class="finding-header">'
                f'<h3>{_esc(finding.title)}</h3>'
                f'<span class="severity-badge" '
                f'style="background: {color}">{finding.severity.value}</span>'
                f'</div>'
                f'<div class="finding-meta">'
                f'{_esc(finding.finding_id)} | {_esc(finding.category.value)} | '
                f'Resource: {_esc(finding.resource)}'
                f'</div>'
                f'<div class="finding-desc">{_esc(finding.description)}</div>'
            )

            if cis_tags:
                parts.append(f'<div class="finding-meta">CIS Controls: {cis_tags}</div>')

            parts.append(
                f'<div class="remediation">'
                f'<div class="remediation-title">Remediation</div>'
                f'{_esc(finding.remediation)}'
                f'</div></div>'
            )

        parts.append("</div>")

    return "\n".join(parts)


def _build_cis_section(
    failing_controls: list,
    passing_controls: list,
) -> str:
    parts = ['<h2>CIS AWS Foundations Benchmark v1.5 Mapping</h2>']
    parts.append("<table>")
    parts.append(
        "<tr><th>Control</th><th>Title</th><th>Section</th>"
        "<th>Level</th><th>Status</th></tr>"
    )

    for control in failing_controls:
        parts.append(
            f"<tr>"
            f"<td>{_esc(control.control_id)}</td>"
            f"<td>{_esc(control.title)}</td>"
            f"<td>{_esc(control.section)}</td>"
            f"<td>L{control.profile_level}</td>"
            f'<td class="fail">FAIL</td>'
            f"</tr>"
        )

    for control in passing_controls:
        parts.append(
            f"<tr>"
            f"<td>{_esc(control.control_id)}</td>"
            f"<td>{_esc(control.title)}</td>"
            f"<td>{_esc(control.section)}</td>"
            f"<td>L{control.profile_level}</td>"
            f'<td class="pass">PASS</td>'
            f"</tr>"
        )

    parts.append("</table>")
    return "\n".join(parts)


def _build_audit_details(summary: AuditSummary) -> str:
    parts = ['<h2>Audit Module Details</h2>']
    parts.append("<table>")
    parts.append(
        "<tr><th>Module</th><th>Category</th><th>Checks</th>"
        "<th>Passed</th><th>Findings</th><th>Duration</th></tr>"
    )

    for result in summary.results:
        parts.append(
            f"<tr>"
            f"<td>{_esc(result.module_name)}</td>"
            f"<td>{_esc(result.category.value)}</td>"
            f"<td>{result.checks_performed}</td>"
            f"<td>{result.checks_passed}</td>"
            f"<td>{len(result.findings)}</td>"
            f"<td>{result.duration_seconds:.3f}s</td>"
            f"</tr>"
        )

    parts.append("</table>")
    return "\n".join(parts)


def _build_compliance_section(
    summary: AuditSummary,
    frameworks: list[str],
) -> str:
    from cloud_audit.charts import compliance_multi_gauge_svg
    from cloud_audit.compliance import FRAMEWORK_CONTROLS, map_compliance

    results = map_compliance(summary, frameworks)
    parts = ['<h2>Compliance Framework Mapping</h2>']

    gauge_data = []
    for fw, cr in results.items():
        gauge_data.append((fw, cr.passing_controls, cr.passing_controls + cr.failing_controls))

    if gauge_data:
        parts.append(
            '<div style="background:#161b22;border:1px solid #30363d;border-radius:8px;'
            'padding:16px;margin:16px 0;text-align:center">'
        )
        parts.append(compliance_multi_gauge_svg(gauge_data))
        parts.append('</div>')

    for fw, cr in results.items():
        controls = {c.control_id: c for c in FRAMEWORK_CONTROLS.get(fw, [])}
        parts.append(f'<h3>{_esc(fw)} -- Score: {cr.score:.1f}%</h3>')
        parts.append('<table>')
        parts.append('<tr><th>Control</th><th>Title</th><th>Status</th></tr>')
        for ctrl_id, status in sorted(cr.control_results.items()):
            ctrl = controls.get(ctrl_id)
            title = ctrl.title if ctrl else "Unknown"
            css = "pass" if status == "PASS" else "fail" if status == "FAIL" else ""
            display = status.replace("_", " ")
            parts.append(
                f'<tr><td>{_esc(ctrl_id)}</td><td>{_esc(title)}</td>'
                f'<td class="{css}">{display}</td></tr>'
            )
        parts.append('</table>')

    return "\n".join(parts)


def _build_footer() -> str:
    return """<div class="footer">
<p>Generated by Cloud Audit Toolkit v1.0.0</p>
<p>This report contains synthetic/mock data for demonstration purposes.</p>
</div>"""


def _build_body_close() -> str:
    return "</body>\n</html>"
