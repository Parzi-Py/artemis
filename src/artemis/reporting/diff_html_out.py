"""Formal HTML renderer for cross-scan diff reports."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from jinja2 import BaseLoader, Environment, select_autoescape

from artemis.storage.diff import ScanDiff


def render_diff_html(diff: ScanDiff) -> str:
    """Render ScanDiff to self-contained formal HTML with autoescape=True."""
    tpl_text = (
        resources.files("artemis.reporting.templates")
        .joinpath("diff_formal.html.j2")
        .read_text(encoding="utf-8")
    )
    env = Environment(
        loader=BaseLoader(),
        autoescape=select_autoescape(default=True, default_for_string=True),
    )
    template = env.from_string(tpl_text)
    return template.render(**diff.model_dump(mode="json"))


def write_diff_html(diff: ScanDiff, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_diff_html(diff), encoding="utf-8")
    return output_path
