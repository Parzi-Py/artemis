"""Rich console summary with ANSI escape sequence sanitization."""

from __future__ import annotations

import re

from rich.console import Console
from rich.table import Table

from artemis.models import ScanReport, Severity

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def sanitize_ansi(text: str) -> str:
    """Strip ANSI control sequences from untrusted target strings before terminal output."""
    return _ANSI_RE.sub("", text)


def print_summary(report: ScanReport, console: Console | None = None) -> None:
    con = console or Console()
    con.print(f"\n[bold]Artemis Assessment Summary[/bold] · Scan ID: [cyan]{report.report.scan_id}[/cyan]")
    con.print(f"Profile: {report.report.profile} · Assets: {len(report.assets)} · Findings: {len(report.findings)} · Not Tested: {len(report.not_tested)}\n")

    if not report.findings:
        con.print("[green]No findings recorded.[/green]")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("ID", style="bold")
    table.add_column("Severity")
    table.add_column("Asset")
    table.add_column("Finding")
    table.add_column("Status")

    sev_style = {
        Severity.CRITICAL: "red",
        Severity.HIGH: "bright_red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "blue",
        Severity.INFO: "dim",
    }

    for f in sorted(report.findings, key=lambda x: x.priority):
        table.add_row(
            f.id,
            f"[{sev_style[f.severity]}]{f.severity.value.upper()}[/{sev_style[f.severity]}]",
            sanitize_ansi(f.asset),
            sanitize_ansi(f.title),
            f.status.value,
        )
    con.print(table)
