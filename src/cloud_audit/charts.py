"""Inline SVG chart generators for audit reports."""

from __future__ import annotations

import math


def cis_gauge_svg(
    passed: int,
    total: int,
    size: int = 160,
) -> str:
    """Semi-circular CIS compliance gauge."""
    pct = (passed / total * 100) if total > 0 else 0
    cx = size / 2
    cy = size * 0.6
    r = size * 0.38

    if pct >= 90:
        color = "#3fb950"
    elif pct >= 70:
        color = "#d29922"
    elif pct >= 50:
        color = "#ff8800"
    else:
        color = "#ff4444"

    arc_length = math.pi * r
    filled = (pct / 100) * arc_length
    empty = arc_length - filled

    h = int(size * 0.72)
    return "\n".join([
        f'<svg width="{size}" height="{h}" xmlns="http://www.w3.org/2000/svg">',
        f'<path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" '
        f'fill="none" stroke="#21262d" stroke-width="14" stroke-linecap="round" />',
        f'<path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" '
        f'fill="none" stroke="{color}" stroke-width="14" stroke-linecap="round" '
        f'stroke-dasharray="{filled:.1f} {empty:.1f}" />',
        f'<text x="{cx}" y="{cy - 8}" text-anchor="middle" fill="{color}" '
        f'font-size="26" font-weight="bold">{pct:.0f}%</text>',
        f'<text x="{cx}" y="{cy + 10}" text-anchor="middle" fill="#8b949e" '
        f'font-size="10">CIS Compliance</text>',
        f'<text x="{cx}" y="{cy + 24}" text-anchor="middle" fill="#666" '
        f'font-size="9">{passed}/{total} controls</text>',
        "</svg>",
    ])


def service_bar_svg(
    data: list[tuple[str, int, str]],
    width: int = 400,
    bar_height: int = 28,
    gap: int = 8,
) -> str:
    """Horizontal bar chart of findings by service.

    data: list of (service_name, finding_count, color)
    """
    if not data:
        return ""

    max_val = max(v for _, v, _ in data) or 1
    label_w = 130
    value_w = 50
    chart_w = width - label_w - value_w
    total_h = len(data) * (bar_height + gap) + gap

    lines = [f'<svg width="{width}" height="{total_h}" xmlns="http://www.w3.org/2000/svg">']

    y = gap
    for label, value, color in data:
        bar_w = max((value / max_val) * chart_w, 3)
        lines.append(
            f'<text x="{label_w - 8}" y="{y + bar_height / 2 + 5}" '
            f'text-anchor="end" fill="#e6edf3" font-size="12">{label}</text>'
        )
        lines.append(
            f'<rect x="{label_w}" y="{y}" width="{bar_w:.1f}" height="{bar_height}" '
            f'rx="4" fill="{color}" opacity="0.85" />'
        )
        lines.append(
            f'<text x="{label_w + bar_w + 8}" y="{y + bar_height / 2 + 5}" '
            f'fill="#8b949e" font-size="12">{value}</text>'
        )
        y += bar_height + gap

    lines.append("</svg>")
    return "\n".join(lines)


def compliance_multi_gauge_svg(
    data: list[tuple[str, int, int]],
    gauge_size: int = 140,
) -> str:
    """Side-by-side compliance gauges for multiple frameworks.

    data: list of (framework_name, passing, total)
    """
    if not data:
        return ""

    gap = 24
    total_width = len(data) * gauge_size + (len(data) - 1) * gap
    h = int(gauge_size * 0.85)

    lines = [f'<svg width="{total_width}" height="{h}" xmlns="http://www.w3.org/2000/svg">']

    fw_colors = {"CIS": "#58a6ff", "NIST": "#a371f7", "ISO27001": "#3fb950"}

    for i, (name, passed, total) in enumerate(data):
        x_offset = i * (gauge_size + gap)
        pct = (passed / total * 100) if total > 0 else 0
        cx = gauge_size / 2
        cy = gauge_size * 0.55
        r = gauge_size * 0.36

        base_color = fw_colors.get(name, "#58a6ff")

        if pct >= 80:
            arc_color = "#3fb950"
        elif pct >= 60:
            arc_color = "#d29922"
        elif pct >= 40:
            arc_color = "#ff8800"
        else:
            arc_color = "#ff4444"

        arc_length = math.pi * r
        filled = (pct / 100) * arc_length
        empty = arc_length - filled

        lines.append(f'<g transform="translate({x_offset}, 0)">')
        lines.append(
            f'<path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" '
            f'fill="none" stroke="#21262d" stroke-width="12" stroke-linecap="round" />'
        )
        lines.append(
            f'<path d="M {cx - r} {cy} A {r} {r} 0 1 1 {cx + r} {cy}" '
            f'fill="none" stroke="{arc_color}" stroke-width="12" stroke-linecap="round" '
            f'stroke-dasharray="{filled:.1f} {empty:.1f}" />'
        )
        lines.append(
            f'<text x="{cx}" y="{cy - 6}" text-anchor="middle" fill="{arc_color}" '
            f'font-size="22" font-weight="bold">{pct:.0f}%</text>'
        )
        lines.append(
            f'<text x="{cx}" y="{cy + 10}" text-anchor="middle" fill="#8b949e" '
            f'font-size="9">{name}</text>'
        )
        lines.append(
            f'<text x="{cx}" y="{cy + 22}" text-anchor="middle" fill="#666" '
            f'font-size="8">{passed}/{total} controls</text>'
        )
        lines.append('</g>')

    lines.append("</svg>")
    return "\n".join(lines)


def trend_sparkline_svg(
    values: list[int],
    width: int = 300,
    height: int = 60,
    color: str = "#58a6ff",
) -> str:
    """Small sparkline chart for trending data."""
    if len(values) < 2:
        return ""

    max_val = max(values) or 1
    min_val = min(values)
    val_range = max_val - min_val or 1

    padding = 4
    chart_w = width - 2 * padding
    chart_h = height - 2 * padding

    points = []
    for i, v in enumerate(values):
        x = padding + (i / (len(values) - 1)) * chart_w
        y = padding + chart_h - ((v - min_val) / val_range) * chart_h
        points.append(f"{x:.1f},{y:.1f}")

    polyline = " ".join(points)
    fill_points = f"{padding},{padding + chart_h} " + polyline + f" {padding + chart_w},{padding + chart_h}"

    lines = [
        f'<svg width="{width}" height="{height}" xmlns="http://www.w3.org/2000/svg">',
        f'<polyline points="{fill_points}" fill="{color}" fill-opacity="0.1" stroke="none" />',
        f'<polyline points="{polyline}" fill="none" stroke="{color}" stroke-width="1.5" '
        f'stroke-linecap="round" stroke-linejoin="round" />',
        f'<circle cx="{points[-1].split(",")[0]}" cy="{points[-1].split(",")[1]}" '
        f'r="3" fill="{color}" />',
        "</svg>",
    ]
    return "\n".join(lines)


def severity_pie_svg(
    segments: list[tuple[str, int, str]],
    size: int = 150,
) -> str:
    """Pie chart for severity distribution."""
    total = sum(v for _, v, _ in segments)
    if total == 0:
        return ""

    cx = cy = size / 2
    r = size / 2 - 8

    lines = [f'<svg width="{size}" height="{size}" xmlns="http://www.w3.org/2000/svg">']

    start_angle = -math.pi / 2
    for label, value, color in segments:
        if value == 0:
            continue
        pct = value / total
        end_angle = start_angle + 2 * math.pi * pct
        large_arc = 1 if pct > 0.5 else 0

        x1 = cx + r * math.cos(start_angle)
        y1 = cy + r * math.sin(start_angle)
        x2 = cx + r * math.cos(end_angle)
        y2 = cy + r * math.sin(end_angle)

        lines.append(
            f'<path d="M {cx} {cy} L {x1:.2f} {y1:.2f} '
            f'A {r} {r} 0 {large_arc} 1 {x2:.2f} {y2:.2f} Z" '
            f'fill="{color}" opacity="0.85">'
            f"<title>{label}: {value} ({pct:.0%})</title></path>"
        )
        start_angle = end_angle

    lines.append("</svg>")
    return "\n".join(lines)
