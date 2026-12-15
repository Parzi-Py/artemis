"""Formal HTML report renderer with strict autoescape=True."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from jinja2 import Environment, BaseLoader, select_autoescape

from artemis.models import ScanReport


def render_html(report: ScanReport) -> str:
    """Render ScanReport to self-contained formal HTML with XSS protections."""
    tpl_text = (
        resources.files("artemis.reporting.templates")
        .joinpath("report_formal.html.j2")
        .read_text(encoding="utf-8")
    )
    env = Environment(
        loader=BaseLoader(),
        autoescape=select_autoescape(default=True, default_for_string=True),
    )
    template = env.from_string(tpl_text)
    payload = report.model_dump(mode="json")
    return template.render(**payload)


def write_html(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html(report), encoding="utf-8")
    return output_path
