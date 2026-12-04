"""Drift detection -- compare current cloud configuration against a saved baseline."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cloud_audit.models import AuditResult, Severity


@dataclass
class DriftItem:
    resource_type: str = ""
    resource_id: str = ""
    field_name: str = ""
    baseline_value: str = ""
    current_value: str = ""
    severity: Severity = Severity.MEDIUM
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "field_name": self.field_name,
            "baseline_value": self.baseline_value,
            "current_value": self.current_value,
            "severity": self.severity.value,
            "description": self.description,
        }


@dataclass
class DriftReport:
    baseline_timestamp: str = ""
    current_timestamp: str = ""
    total_resources_checked: int = 0
    drifted: int = 0
    new_resources: int = 0
    removed_resources: int = 0
    items: list[DriftItem] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_timestamp": self.baseline_timestamp,
            "current_timestamp": self.current_timestamp,
            "total_resources_checked": self.total_resources_checked,
            "drifted": self.drifted,
            "new_resources": self.new_resources,
            "removed_resources": self.removed_resources,
            "items": [i.to_dict() for i in self.items],
        }


def save_baseline(results: list[AuditResult], output_path: str) -> str:
    """Save current audit results as a baseline snapshot for future drift detection."""
    baseline = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "resources": {},
    }
    for r in results:
        key = f"{r.check_id}:{r.resource_id}"
        baseline["resources"][key] = {
            "check_id": r.check_id,
            "resource_id": r.resource_id,
            "service": r.service,
            "severity": r.severity.value,
            "status": r.status,
            "title": r.title,
            "details": r.details,
        }

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(baseline, f, indent=2)
    return str(path)


def load_baseline(path: str) -> dict[str, Any]:
    """Load a previously saved baseline snapshot."""
    with open(path) as f:
        return json.load(f)


def detect_drift(
    baseline_data: dict[str, Any],
    current_results: list[AuditResult],
) -> DriftReport:
    """Compare current results against baseline and identify configuration drift."""
    baseline_resources = baseline_data.get("resources", {})
    baseline_ts = baseline_data.get("timestamp", "unknown")

    current_map: dict[str, AuditResult] = {}
    for r in current_results:
        key = f"{r.check_id}:{r.resource_id}"
        current_map[key] = r

    all_keys = set(baseline_resources.keys()) | set(current_map.keys())
    items: list[DriftItem] = []
    new_count = 0
    removed_count = 0

    for key in sorted(all_keys):
        base = baseline_resources.get(key)
        curr = current_map.get(key)

        if base and not curr:
            removed_count += 1
            items.append(DriftItem(
                resource_type=base.get("service", "unknown"),
                resource_id=base.get("resource_id", key),
                field_name="resource",
                baseline_value="present",
                current_value="removed",
                severity=Severity.MEDIUM,
                description=f"Resource {base.get('resource_id', key)} no longer found in audit",
            ))
            continue

        if curr and not base:
            new_count += 1
            items.append(DriftItem(
                resource_type=curr.service,
                resource_id=curr.resource_id,
                field_name="resource",
                baseline_value="absent",
                current_value="present",
                severity=Severity.LOW,
                description=f"New resource {curr.resource_id} not in baseline",
            ))
            continue

        if base and curr:
            base_status = base.get("status", "")
            if base_status != curr.status:
                sev = Severity.HIGH if curr.status == "FAIL" else Severity.MEDIUM
                items.append(DriftItem(
                    resource_type=curr.service,
                    resource_id=curr.resource_id,
                    field_name="status",
                    baseline_value=base_status,
                    current_value=curr.status,
                    severity=sev,
                    description=f"{curr.resource_id} status changed: {base_status} -> {curr.status}",
                ))

            base_severity = base.get("severity", "")
            if base_severity != curr.severity.value:
                items.append(DriftItem(
                    resource_type=curr.service,
                    resource_id=curr.resource_id,
                    field_name="severity",
                    baseline_value=base_severity,
                    current_value=curr.severity.value,
                    severity=Severity.MEDIUM,
                    description=f"{curr.resource_id} severity changed: {base_severity} -> {curr.severity.value}",
                ))

    report = DriftReport(
        baseline_timestamp=baseline_ts,
        current_timestamp=datetime.now(timezone.utc).isoformat(),
        total_resources_checked=len(all_keys),
        drifted=len([i for i in items if i.field_name != "resource"]),
        new_resources=new_count,
        removed_resources=removed_count,
        items=items,
    )
    return report


def format_drift_report(report: DriftReport) -> str:
    """Format drift report as terminal text."""
    lines = [
        "Configuration Drift Report",
        "=" * 60,
        f"Baseline:  {report.baseline_timestamp}",
        f"Current:   {report.current_timestamp}",
        f"Resources: {report.total_resources_checked}",
        f"Drifted:   {report.drifted}",
        f"New:       {report.new_resources}",
        f"Removed:   {report.removed_resources}",
        "",
    ]

    if not report.items:
        lines.append("No drift detected.")
        return "\n".join(lines)

    lines.append(f"{'Severity':<10s} {'Resource':<30s} {'Field':<10s} {'Change'}")
    lines.append("-" * 70)

    for item in sorted(report.items, key=lambda i: ["critical", "high", "medium", "low", "info"].index(i.severity.value)):
        lines.append(
            f"{item.severity.value:<10s} {item.resource_id:<30s} "
            f"{item.field_name:<10s} {item.baseline_value} -> {item.current_value}"
        )
    return "\n".join(lines)
