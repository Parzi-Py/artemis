"""Formal HTML report renderer with strict autoescape=True."""

from __future__ import annotations

import re
from importlib import resources
from pathlib import Path

from jinja2 import BaseLoader, Environment, select_autoescape

from artemis.models import ScanReport

_SVC_RE = re.compile(
    r"^(?P<port>\S+)\s+(?P<service>[^\s(\[]+)(?:\s+\((?P<product>[^)]*)\))?(?:\s+\[(?P<reason>[^\]]+)\])?$"
)


def parse_service_entry(raw: str) -> dict[str, str]:
    """Split a normalized service string into port, service, product, and reason columns."""
    m = _SVC_RE.match(raw.strip())
    if not m:
        return {"port": "—", "service": raw, "product": "—", "reason": "—"}
    return {
        "port": m.group("port") or "—",
        "service": m.group("service") or "—",
        "product": m.group("product") or "—",
        "reason": m.group("reason") or "—",
    }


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
    env.filters["parse_service"] = parse_service_entry
    template = env.from_string(tpl_text)
    payload = report.model_dump(mode="json")
    return template.render(**payload)


def write_html(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html(report), encoding="utf-8")
    return output_path
