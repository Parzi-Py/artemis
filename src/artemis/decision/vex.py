"""OpenVEX support for tracking and exporting confirmed non-affected findings."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from artemis.models import FindingStatus, ScanReport


def render_openvex(report: ScanReport) -> str:
    """Export findings marked as not_affected (or all with status) into OpenVEX v0.2.0 JSON."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    statements: list[dict[str, Any]] = []
    for f in report.findings:
        if not f.cve:
            continue
        status = (
            "not_affected"
            if f.status == FindingStatus.NOT_AFFECTED
            else ("affected" if f.status == FindingStatus.CONFIRMED else "under_investigation")
        )
        stmt: dict[str, Any] = {
            "vulnerability": {"name": f.cve[0]},
            "products": [{"@id": f"pkg:artemis/{f.asset}"}],
            "status": status,
        }
        if status == "not_affected":
            stmt["justification"] = "vulnerable_code_not_present"
            stmt["impact_statement"] = f.remediation or "Confirmed not affected during triage."
        statements.append(stmt)

    doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://artemis.local/vex/{report.report.scan_id}",
        "author": "Artemis",
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }
    return json.dumps(doc, indent=2)


def write_openvex(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_openvex(report), encoding="utf-8")
    return output_path


def apply_openvex(report: ScanReport, vex_path: Path) -> int:
    """Mark findings matching OpenVEX 'not_affected' statements as NOT_AFFECTED."""
    data = json.loads(vex_path.read_text(encoding="utf-8"))
    not_affected_cves: set[str] = set()
    for stmt in data.get("statements", []):
        if stmt.get("status") == "not_affected":
            vuln_name = stmt.get("vulnerability", {}).get("name")
            if vuln_name:
                not_affected_cves.add(str(vuln_name).upper())

    updated = 0
    for f in report.findings:
        if any(c.upper() in not_affected_cves for c in f.cve):
            f.status = FindingStatus.NOT_AFFECTED
            updated += 1
    return updated
