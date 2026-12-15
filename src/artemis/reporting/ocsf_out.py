"""OCSF (Open Cybersecurity Schema Framework) Vulnerability Finding JSONL exporter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from artemis import __version__
from artemis.models import ScanReport, Severity

_OCSF_SEV_ID: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 2,
    Severity.MEDIUM: 3,
    Severity.HIGH: 4,
    Severity.CRITICAL: 5,
}


def render_ocsf_jsonl(report: ScanReport) -> str:
    """Render findings as OCSF Finding (class_uid 2002) JSONL records for SIEM ingestion."""
    lines: list[str] = []
    for f in report.findings:
        record: dict[str, Any] = {
            "class_uid": 2002,
            "class_name": "Vulnerability Finding",
            "category_uid": 2,
            "category_name": "Findings",
            "activity_id": 1,
            "severity_id": _OCSF_SEV_ID[f.severity],
            "severity": f.severity.value.upper(),
            "status": f.status.value,
            "time": report.report.generated_utc,
            "metadata": {
                "product": {"name": "Artemis", "version": __version__},
                "uid": f.stable_hash,
            },
            "finding_info": {
                "uid": f.id,
                "title": f.title,
                "desc": f.description,
                "types": f.cve or f.cwe,
            },
            "resources": [
                {"name": f.asset, "uid": f.location, "type": "Asset"}
            ],
            "vulnerabilities": [
                {
                    "cve": {"uid": c} for c in f.cve
                }
            ] if f.cve else [],
        }
        lines.append(json.dumps(record))
    return "\n".join(lines) + ("\n" if lines else "")


def write_ocsf(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_ocsf_jsonl(report), encoding="utf-8")
    return output_path
