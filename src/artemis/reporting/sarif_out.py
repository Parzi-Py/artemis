"""SARIF 2.1.0 exporter for CI/CD security integrations (GitHub, GitLab, DefectDojo)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from artemis import __version__
from artemis.models import ScanReport, Severity

_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(report: ScanReport) -> str:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        rule_id = f.cve[0] if f.cve else f.id
        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.remediation},
                "properties": {
                    "tags": [f.source_plugin, f.severity.value],
                },
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL[f.severity],
                "message": {"text": f"{f.title} ({f.asset} · {f.location})"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location},
                        }
                    }
                ],
                "properties": {
                    "confidence": f.confidence.value,
                    "status": f.status.value,
                    "stable_hash": f.stable_hash,
                    "ssvc_action": f.ssvc_action.value if f.ssvc_action else None,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Artemis",
                        "version": __version__,
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def write_sarif(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_sarif(report), encoding="utf-8")
    return output_path
