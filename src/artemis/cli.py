"""Artemis CLI entry point (English by default)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from artemis import SCHEMA_VERSION, __version__
from artemis.models import (
    Asset,
    Finding,
    NotTested,
    ReportMeta,
    SEVERITY_ORDER,
    SOCObservabilityEntry,
    ScanReport,
    ScopeInfo,
    Severity,
)
from artemis.network_gate import NetworkGate, ScopeGuard, ScopeViolationError, load_profile
from artemis.plugin_manager import PluginManager
from artemis.plugins.base import ScanContext
from artemis.reporting.console import print_summary
from artemis.reporting.html_out import write_html
from artemis.reporting.json_out import render_json, write_json

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "artemis"

app = typer.Typer(
    name="artemis",
    help="Artemis — Modular vulnerability assessment & consolidation platform for Kali Linux.",
    context_settings={"help_option_names": ["-h", "--help"]},
    no_args_is_help=True,
)
plugins_app = typer.Typer(
    help="List, inspect, or validate built-in and external plugins.",
    context_settings={"help_option_names": ["-h", "--help"]},
    no_args_is_help=True,
)
app.add_typer(plugins_app, name="plugins")
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"Artemis {__version__} (schema v{SCHEMA_VERSION})")
        raise typer.Exit(code=0)


@app.callback()
def main(
    version: bool = typer.Option(
        False, "-v", "--version", callback=_version_callback, is_eager=True,
        help="Show Artemis version and schema version, then exit.",
    ),
) -> None:
    """Artemis root CLI callback."""


@app.command()
def scan(
    target: list[str] = typer.Option([], "-t", "--target", help="Target IP, CIDR, hostname, or URL (repeatable)."),
    targets_file: Optional[Path] = typer.Option(None, "-T", "--targets-file", help="File containing authorized targets."),
    exclude: list[str] = typer.Option([], "-x", "--exclude", help="Target IP, CIDR, or host to exclude (repeatable)."),
    window: str = typer.Option("Unspecified", "--window", help="Authorized assessment window label for the report."),
    profile: str = typer.Option("standard", "-p", "--profile", help="Cadence profile: passive | low-rate | standard."),
    plugins: Optional[str] = typer.Option(None, "--plugins", help="Comma-separated list of plugins to run."),
    allow_intrusive: bool = typer.Option(False, "--allow-intrusive", help="Explicitly allow plugins marked as 'intrusive'."),
    nmap_scripts: Optional[str] = typer.Option(None, "--nmap-scripts", help="Safe NSE scripts or categories for nmap_adapter."),
    formats: str = typer.Option("html", "-f", "--format", help="Output formats (comma-separated): html,json."),
    output_dir: Path = typer.Option(Path("./artemis-reports"), "-o", "--output-dir", help="Directory for generated deliverables."),
    title: str = typer.Option("Vulnerability Assessment Report", "--title", help="Custom report title."),
    tlp: str = typer.Option("AMBER", "--tlp", help="TLP classification: CLEAR|GREEN|AMBER|AMBER+STRICT|RED."),
    soc_annex: bool = typer.Option(False, "--soc-annex", help="Include Section 7 (SOC Observability Annex) in the HTML report."),
    json_stdout: bool = typer.Option(False, "--json-stdout", help="Print clean JSON report to stdout."),
    fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Return exit code 1 if findings >= severity."),
    config_dir: Path = typer.Option(DEFAULT_CONFIG_DIR, "--config", help="Path to custom configuration directory."),
) -> None:
    """Run a vulnerability assessment against authorized targets."""
    all_targets = list(target)
    if targets_file is not None:
        if not targets_file.is_file():
            console.print(f"[red]Targets file not found: {targets_file}[/red]")
            raise typer.Exit(code=2)
        all_targets.extend(
            line.strip() for line in targets_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )

    if not all_targets:
        console.print("[red]No targets specified. Use -t or -T.[/red]")
        raise typer.Exit(code=2)

    try:
        cadence = load_profile(profile, config_dir=config_dir)
        scope = ScopeGuard(authorized=all_targets, excluded=exclude)
        gate = NetworkGate(scope=scope, profile=cadence)
    except (FileNotFoundError, ScopeViolationError, ValueError) as exc:
        console.print(f"[red]Configuration error: {exc}[/red]")
        raise typer.Exit(code=2)

    pm = PluginManager(config_dir=config_dir)
    selected_names = [p.strip() for p in plugins.split(",") if p.strip()] if plugins else None
    runnable, skipped = pm.select(names=selected_names, allow_intrusive=allow_intrusive)

    ctx = ScanContext(
        targets=all_targets,
        gate=gate,
        config_dir=config_dir,
        allow_intrusive=allow_intrusive,
        nmap_scripts=nmap_scripts,
    )

    async def _execute() -> tuple[list[Asset], list[Finding], list[NotTested], list[SOCObservabilityEntry]]:
        assets_acc: dict[str, Asset] = {}
        findings_acc: list[Finding] = []
        not_tested_acc: list[NotTested] = [
            NotTested(check=name, asset="all", reason=reason) for name, reason in skipped
        ]
        soc_acc: list[SOCObservabilityEntry] = []

        for rec in runnable:
            res = await rec.plugin.run(ctx)
            for a in res.assets:
                assets_acc[a.address] = a
            findings_acc.extend(res.findings)
            not_tested_acc.extend(res.not_tested)
            soc_acc.extend(res.soc_entries)
            ctx.discovered_assets = list(assets_acc.values())

        return list(assets_acc.values()), findings_acc, not_tested_acc, soc_acc

    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assets, findings, not_tested, soc_entries = asyncio.run(_execute())
    finished = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    scan_id = f"ART-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    tlp_val = tlp.upper() if tlp.upper() in {"CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"} else "AMBER"

    report = ScanReport(
        report=ReportMeta(
            title=title,
            tlp=tlp_val,  # type: ignore[arg-type]
            scan_id=scan_id,
            profile=cadence.name,
            started_utc=started,
            finished_utc=finished,
            headline=f"Evaluated {len(all_targets)} target(s); identified {len(findings)} finding(s) across {len(assets)} asset(s).",
        ),
        scope=ScopeInfo(window=window, authorized=all_targets, excluded=exclude),
        assets=assets,
        findings=findings,
        not_tested=not_tested,
        soc_observability=soc_entries if soc_annex else [],
    )

    if json_stdout:
        typer.echo(render_json(report))
    else:
        fmt_list = [f.strip().lower() for f in formats.split(",") if f.strip()]
        for fmt in fmt_list:
            if fmt == "html":
                out_file = write_html(report, output_dir / f"{scan_id}.html")
                console.print(f"[green]HTML report written:[/green] {out_file}")
            elif fmt == "json":
                out_file = write_json(report, output_dir / f"{scan_id}.json")
                console.print(f"[green]JSON report written:[/green] {out_file}")
            else:
                console.print(f"[yellow]Format '{fmt}' will be available in Phase 3.[/yellow]")
        print_summary(report, console=console)

    if fail_on is not None:
        highest = report.highest_severity()
        if highest is not None and SEVERITY_ORDER[highest] <= SEVERITY_ORDER[fail_on]:
            raise typer.Exit(code=1)


@plugins_app.command("list")
def plugins_list(
    config_dir: Path = typer.Option(DEFAULT_CONFIG_DIR, "--config", help="Path to custom configuration directory."),
) -> None:
    """List all discovered plugins, safety level, and external binary status."""
    pm = PluginManager(config_dir=config_dir)
    records = pm.discover()

    table = Table(title="Artemis Plugins", show_header=True, header_style="bold")
    table.add_column("Name", style="cyan")
    table.add_column("Category")
    table.add_column("Safety")
    table.add_column("Origin")
    table.add_column("Binaries")

    for rec in records:
        bin_status = "[green]OK[/green]" if not rec.missing_binaries else f"[yellow]Missing: {', '.join(rec.missing_binaries)}[/yellow]"
        table.add_row(
            rec.plugin.name,
            rec.plugin.category,
            rec.plugin.safety,
            rec.origin,
            bin_status,
        )
    console.print(table)


@plugins_app.command("info")
def plugins_info(
    name: str = typer.Argument(..., help="Plugin name to inspect."),
    config_dir: Path = typer.Option(DEFAULT_CONFIG_DIR, "--config", help="Path to custom configuration directory."),
) -> None:
    """Show metadata and required binaries for a plugin."""
    pm = PluginManager(config_dir=config_dir)
    rec = pm.get(name)
    if rec is None:
        console.print(f"[red]Plugin not found: {name}[/red]")
        raise typer.Exit(code=2)
    console.print(f"[bold]{rec.plugin.name}[/bold] v{rec.plugin.version} ({rec.origin})")
    console.print(f"Category: {rec.plugin.category} | Safety: {rec.plugin.safety}")
    console.print(f"Description: {rec.plugin.description}")
    console.print(f"Required binaries: {', '.join(rec.plugin.requires_binaries) or 'None'}")


@plugins_app.command("validate")
def plugins_validate(
    config_dir: Path = typer.Option(DEFAULT_CONFIG_DIR, "--config", help="Path to custom configuration directory."),
) -> None:
    """Validate all local plugins and YAML rules."""
    pm = PluginManager(config_dir=config_dir)
    issues = pm.validate_config_assets()
    if issues:
        for issue in issues:
            console.print(f"[red]Validation error:[/red] {issue}")
        raise typer.Exit(code=2)
    console.print("[green]All local plugins and YAML rules are valid.[/green]")
