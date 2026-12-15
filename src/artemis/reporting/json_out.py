"""Clean JSON / JSONL exporter for automation and CI pipelines."""

from __future__ import annotations

from pathlib import Path

from artemis.models import ScanReport


def render_json(report: ScanReport, *, indent: int | None = 2) -> str:
    return report.model_dump_json(indent=indent)


def write_json(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_json(report), encoding="utf-8")
    return output_path
