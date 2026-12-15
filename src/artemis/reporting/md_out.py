"""Markdown report exporter for wikis, Git repositories, and issue trackers."""

from __future__ import annotations

from pathlib import Path

from artemis.models import ScanReport


def render_markdown(report: ScanReport) -> str:
    lines: list[str] = [
        f"# {report.report.title}",
        "",
        f"- **Scan ID:** `{report.report.scan_id}`",
        f"- **TLP:** `{report.report.tlp}`",
        f"- **Profile:** `{report.report.profile}`",
        f"- **Started (UTC):** {report.report.started_utc}",
        f"- **Finished (UTC):** {report.report.finished_utc}",
        f"- **Summary:** {report.report.headline}",
        "",
        "## Scope",
        f"- **Authorized:** {', '.join(f'`{t}`' for t in report.scope.authorized)}",
        f"- **Excluded:** {', '.join(f'`{t}`' for t in report.scope.excluded) or 'None'}",
        "",
        "## Findings",
        "",
        "| ID | Severity | Finding | Asset | Status | Confidence | SSVC |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in sorted(report.findings, key=lambda x: x.priority):
        ssvc = f.ssvc_action.value if f.ssvc_action else "—"
        lines.append(
            f"| {f.id} | {f.severity.value.upper()} | {f.title} | `{f.asset}` | {f.status.value} | {f.confidence.value} | {ssvc} |"
        )

    if report.not_tested:
        lines.extend(["", "## Controls Not Tested", ""])
        for n in report.not_tested:
            lines.append(f"- `{n.check}` on `{n.asset}`: {n.reason}")

    return "\n".join(lines) + "\n"


def write_markdown(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_markdown(report), encoding="utf-8")
    return output_path
