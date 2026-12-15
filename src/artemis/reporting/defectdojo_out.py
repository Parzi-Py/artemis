"""DefectDojo Generic Findings Import JSON exporter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from artemis.models import FindingStatus, ScanReport


def render_defectdojo(report: ScanReport) -> str:
    """Render ScanReport to DefectDojo 'Generic Findings Import' JSON schema."""
    findings_list: list[dict[str, Any]] = []
    for f in report.findings:
        sev = "Info" if f.severity.value == "info" else f.severity.value.capitalize()
        entry: dict[str, Any] = {
            "title": f.title,
            "date": report.report.started_utc[:10],
            "severity": sev,
            "description": f.description,
            "mitigation": f.remediation,
            "impact": f"Asset: {f.asset} ({f.location})",
            "endpoints": [f.location],
            "active": f.status != FindingStatus.NOT_AFFECTED,
            "verified": f.status == FindingStatus.CONFIRMED,
            "false_p": f.status == FindingStatus.NOT_AFFECTED,
            "unique_id_from_tool": f.stable_hash,
        }
        if f.cve:
            entry["cve"] = f.cve[0]
        if f.cwe:
            digits = "".join(ch for ch in f.cwe[0] if ch.isdigit())
            if digits:
                entry["cwe"] = int(digits)
        if f.cvss:
            entry["cvssv3_score"] = f.cvss.score
            if f.cvss.vector:
                entry["cvssv3"] = f.cvss.vector
        if f.references:
            entry["references"] = "\n".join(f.references)
        findings_list.append(entry)

    return json.dumps({"findings": findings_list}, indent=2)


def write_defectdojo(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_defectdojo(report), encoding="utf-8")
    return output_path
