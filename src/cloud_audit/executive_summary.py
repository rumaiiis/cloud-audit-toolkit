"""Executive summary generator -- one-page overview for leadership."""

from __future__ import annotations

import html

from cloud_audit.charts import (
    cis_gauge_svg,
    severity_pie_svg,
)
from cloud_audit.models import AuditSummary, Severity
from cloud_audit.risk_scorer import RiskReport


def _esc(text: str) -> str:
    return html.escape(str(text))


def _risk_heatmap_svg(report: RiskReport, width: int = 500, height: int = 200) -> str:
    cats = sorted(report.category_scores.items(), key=lambda x: -x[1])
    if not cats:
        return ""

    max_score = max(s for _, s in cats) or 1
    cell_w = min(120, (width - 40) // max(len(cats), 1))
    cell_h = 70

    lines = [f'<svg width="{len(cats) * (cell_w + 8) + 20}" height="{height}" xmlns="http://www.w3.org/2000/svg">']

    for i, (cat, score) in enumerate(cats):
        x = 10 + i * (cell_w + 8)
        y = 30
        intensity = min(score / max_score, 1.0)

        if intensity > 0.7:
            fill = "#ff4444"
            text_color = "#ffffff"
        elif intensity > 0.4:
            fill = "#ff8800"
            text_color = "#ffffff"
        elif intensity > 0.2:
            fill = "#d29922"
            text_color = "#0d1117"
        else:
            fill = "#238636"
            text_color = "#ffffff"

        lines.append(
            f'<rect x="{x}" y="{y}" width="{cell_w}" height="{cell_h}" '
            f'rx="8" fill="{fill}" opacity="0.85" />'
        )
        lines.append(
            f'<text x="{x + cell_w / 2}" y="{y + 28}" text-anchor="middle" '
            f'fill="{text_color}" font-size="18" font-weight="bold">{score:.0f}</text>'
        )
        lines.append(
            f'<text x="{x + cell_w / 2}" y="{y + 48}" text-anchor="middle" '
            f'fill="{text_color}" font-size="10" opacity="0.9">{_esc(cat)}</text>'
        )

    lines.append(
        f'<text x="10" y="20" fill="#8b949e" font-size="11">Risk Score by Category</text>'
    )
    lines.append("</svg>")
    return "\n".join(lines)


def _grade_badge_svg(grade: str, size: int = 80) -> str:
    colors = {
        "A": "#238636", "B": "#3fb950", "C": "#d29922",
        "D": "#ff8800", "F": "#ff4444",
    }
    color = colors.get(grade, "#888")
    cx = size / 2
    return "\n".join([
        f'<svg width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">',
        f'<circle cx="{cx}" cy="{cx}" r="{cx - 4}" fill="none" stroke="{color}" stroke-width="4" />',
        f'<text x="{cx}" y="{cx + 12}" text-anchor="middle" fill="{color}" '
        f'font-size="36" font-weight="bold">{grade}</text>',
        "</svg>",
    ])


def generate_executive_html(
    summary: AuditSummary,
    risk_report: RiskReport,
) -> str:
    sev_counts = {s: len(f) for s, f in summary.findings_by_severity.items()}

    gauge = cis_gauge_svg(summary.total_passed, summary.total_checks, size=130)
    grade_badge = _grade_badge_svg(risk_report.grade, 90)
    heatmap = _risk_heatmap_svg(risk_report)

    pie = severity_pie_svg([
        ("Critical", sev_counts.get(Severity.CRITICAL, 0), "#ff4444"),
        ("High", sev_counts.get(Severity.HIGH, 0), "#ff8800"),
        ("Medium", sev_counts.get(Severity.MEDIUM, 0), "#ffcc00"),
        ("Low", sev_counts.get(Severity.LOW, 0), "#44aaff"),
        ("Info", sev_counts.get(Severity.INFO, 0), "#888888"),
    ])

    critical = sev_counts.get(Severity.CRITICAL, 0)
    high = sev_counts.get(Severity.HIGH, 0)
    urgent = critical + high

    top_risks_html = ""
    for f in risk_report.top_risks[:5]:
        sev_color = {
            Severity.CRITICAL: "#ff4444", Severity.HIGH: "#ff8800",
            Severity.MEDIUM: "#ffcc00", Severity.LOW: "#44aaff",
        }.get(f.severity, "#888")
        top_risks_html += (
            f'<div style="display:flex;align-items:center;gap:10px;padding:8px 0;'
            f'border-bottom:1px solid #21262d">'
            f'<span style="background:{sev_color};color:#0d1117;padding:2px 8px;'
            f'border-radius:10px;font-size:0.75em;font-weight:bold;min-width:70px;'
            f'text-align:center">{f.severity.value}</span>'
            f'<span style="flex:1">{_esc(f.title)}</span>'
            f'<span style="color:#8b949e;font-size:0.85em">{_esc(f.resource)}</span>'
            f'</div>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Executive Security Summary -- {_esc(summary.account_id)}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: #0d1117;
    color: #e6edf3;
    padding: 30px;
    max-width: 960px;
    margin: 0 auto;
}}
h1 {{ color: #58a6ff; font-size: 1.6em; margin-bottom: 4px; }}
.subtitle {{ color: #8b949e; font-size: 0.85em; margin-bottom: 24px; }}
.card {{
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 10px;
    padding: 20px;
    margin: 12px 0;
}}
.metric-row {{
    display: flex;
    gap: 12px;
    flex-wrap: wrap;
    margin: 16px 0;
}}
.metric {{
    background: #161b22;
    border: 1px solid #30363d;
    border-radius: 8px;
    padding: 14px 20px;
    text-align: center;
    flex: 1;
    min-width: 120px;
}}
.metric .value {{
    font-size: 1.8em;
    font-weight: bold;
    display: block;
}}
.metric .label {{ color: #8b949e; font-size: 0.8em; }}
h2 {{
    color: #58a6ff;
    font-size: 1.1em;
    margin: 24px 0 10px 0;
    border-bottom: 1px solid #30363d;
    padding-bottom: 6px;
}}
.footer {{
    margin-top: 30px;
    color: #484f58;
    font-size: 0.8em;
    text-align: center;
}}
</style>
</head>
<body>

<div style="display:flex;justify-content:space-between;align-items:flex-start">
    <div>
        <h1>Security Posture Summary</h1>
        <p class="subtitle">Account {_esc(summary.account_id)} | {_esc(summary.region)}</p>
    </div>
    <div style="text-align:center">
        {grade_badge}
        <div style="color:#8b949e;font-size:0.75em;margin-top:-4px">
            Risk: {risk_report.risk_level}
        </div>
    </div>
</div>

<div class="metric-row">
    <div class="metric">
        <span class="value" style="color:#58a6ff">{summary.total_findings}</span>
        <span class="label">Total Findings</span>
    </div>
    <div class="metric">
        <span class="value" style="color:#ff4444">{urgent}</span>
        <span class="label">Urgent (Critical+High)</span>
    </div>
    <div class="metric">
        <span class="value" style="color:#3fb950">{summary.total_passed}/{summary.total_checks}</span>
        <span class="label">Checks Passed</span>
    </div>
    <div class="metric">
        <span class="value" style="color:#d29922">{risk_report.total_risk_score:.0f}</span>
        <span class="label">Risk Score</span>
    </div>
</div>

<div style="display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start">
    <div class="card" style="text-align:center;flex:0 0 auto">
        <div style="color:#8b949e;font-size:0.75em;text-transform:uppercase;margin-bottom:6px">Compliance</div>
        {gauge}
    </div>
    <div class="card" style="text-align:center;flex:0 0 auto">
        <div style="color:#8b949e;font-size:0.75em;text-transform:uppercase;margin-bottom:6px">Severity Split</div>
        {pie}
    </div>
    <div class="card" style="flex:1">
        {heatmap}
    </div>
</div>

<h2>Top Risks</h2>
<div class="card">
    {top_risks_html if top_risks_html else '<p style="color:#8b949e">No high-risk findings.</p>'}
</div>

<div class="footer">
    <p>Generated by Cloud Audit Toolkit | Synthetic data for demonstration</p>
</div>

</body>
</html>"""
