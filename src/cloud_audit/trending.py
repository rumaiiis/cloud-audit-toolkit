"""Severity trending over time -- stores audit results in SQLite for historical analysis."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from cloud_audit.models import AuditSummary, Severity

DEFAULT_DB = "audit_history.db"


def _get_db(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            run_time TEXT NOT NULL,
            account_id TEXT NOT NULL,
            region TEXT NOT NULL,
            mock_mode INTEGER NOT NULL,
            total_findings INTEGER NOT NULL,
            total_checks INTEGER NOT NULL,
            checks_passed INTEGER NOT NULL,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            info_count INTEGER DEFAULT 0,
            findings_json TEXT,
            duration_seconds REAL DEFAULT 0
        )
    """)
    conn.commit()
    return conn


def save_audit_run(summary: AuditSummary, db_path: str = DEFAULT_DB) -> int:
    conn = _get_db(db_path)
    sev_counts = {s: len(f) for s, f in summary.findings_by_severity.items()}

    findings_data = []
    for f in summary.all_findings:
        findings_data.append({
            "id": f.finding_id,
            "title": f.title,
            "severity": f.severity.value,
            "category": f.category.value,
            "resource": f.resource,
        })

    duration = 0.0
    if summary.start_time and summary.end_time:
        duration = (summary.end_time - summary.start_time).total_seconds()

    cursor = conn.execute(
        """INSERT INTO audit_runs
           (run_time, account_id, region, mock_mode,
            total_findings, total_checks, checks_passed,
            critical_count, high_count, medium_count, low_count, info_count,
            findings_json, duration_seconds)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            datetime.utcnow().isoformat(),
            summary.account_id,
            summary.region,
            int(summary.mock_mode),
            summary.total_findings,
            summary.total_checks,
            summary.total_passed,
            sev_counts.get(Severity.CRITICAL, 0),
            sev_counts.get(Severity.HIGH, 0),
            sev_counts.get(Severity.MEDIUM, 0),
            sev_counts.get(Severity.LOW, 0),
            sev_counts.get(Severity.INFO, 0),
            json.dumps(findings_data),
            duration,
        ),
    )
    conn.commit()
    run_id = cursor.lastrowid
    conn.close()
    return run_id


def get_trend_data(
    db_path: str = DEFAULT_DB,
    limit: int = 30,
    account_id: Optional[str] = None,
) -> list[dict]:
    conn = _get_db(db_path)
    query = """
        SELECT run_time, total_findings, total_checks, checks_passed,
               critical_count, high_count, medium_count, low_count, info_count
        FROM audit_runs
    """
    params: list = []
    if account_id:
        query += " WHERE account_id = ?"
        params.append(account_id)
    query += " ORDER BY run_time DESC LIMIT ?"
    params.append(limit)

    rows = conn.execute(query, params).fetchall()
    conn.close()

    results = []
    for row in reversed(rows):
        results.append({
            "run_time": row[0],
            "total_findings": row[1],
            "total_checks": row[2],
            "checks_passed": row[3],
            "critical": row[4],
            "high": row[5],
            "medium": row[6],
            "low": row[7],
            "info": row[8],
        })
    return results


def get_run_findings(
    run_id: int,
    db_path: str = DEFAULT_DB,
) -> list[dict]:
    conn = _get_db(db_path)
    row = conn.execute(
        "SELECT findings_json FROM audit_runs WHERE id = ?", (run_id,)
    ).fetchone()
    conn.close()
    if not row or not row[0]:
        return []
    return json.loads(row[0])


def diff_runs(
    run_a_findings: list[dict],
    run_b_findings: list[dict],
) -> dict:
    ids_a = {f["id"] for f in run_a_findings}
    ids_b = {f["id"] for f in run_b_findings}

    new_findings = [f for f in run_b_findings if f["id"] not in ids_a]
    resolved = [f for f in run_a_findings if f["id"] not in ids_b]
    persistent = [f for f in run_b_findings if f["id"] in ids_a]

    return {
        "new": new_findings,
        "resolved": resolved,
        "persistent": persistent,
        "summary": {
            "new_count": len(new_findings),
            "resolved_count": len(resolved),
            "persistent_count": len(persistent),
            "net_change": len(new_findings) - len(resolved),
        },
    }


def get_latest_two_runs(
    db_path: str = DEFAULT_DB,
) -> tuple[Optional[int], Optional[int]]:
    conn = _get_db(db_path)
    rows = conn.execute(
        "SELECT id FROM audit_runs ORDER BY run_time DESC LIMIT 2"
    ).fetchall()
    conn.close()
    if len(rows) < 2:
        return (rows[0][0] if rows else None, None)
    return (rows[0][0], rows[1][0])
