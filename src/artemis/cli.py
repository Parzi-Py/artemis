"""Artemis CLI entry point (English by default)."""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import typer
import yaml
from rich.console import Console
from rich.table import Table

from artemis import SCHEMA_VERSION, __version__
from artemis.decision.vex import apply_openvex, write_openvex
from artemis.intel.matcher import correlate_asset_cpes, enrich_findings_from_db
from artemis.intel.sync import export_db_bundle, import_db_bundle, update_intelligence_db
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
from artemis.plugins.importers import SUPPORTED_IMPORT_FORMATS, import_external_report
from artemis.reporting.console import print_summary
from artemis.reporting.defectdojo_out import write_defectdojo
from artemis.reporting.diff_html_out import render_diff_html, write_diff_html
from artemis.reporting.html_out import write_html
from artemis.reporting.json_out import render_json, write_json
from artemis.reporting.md_out import write_markdown
from artemis.reporting.ocsf_out import write_ocsf
from artemis.reporting.sarif_out import write_sarif
from artemis.storage.db import ArtemisDB
from artemis.storage.diff import compute_scan_diff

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


def _load_scan_config(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    if not path.is_file():
        raise FileNotFoundError(f"Scan config file not found: {path}")
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"Invalid scan config format in {path}")
    return data


def _parse_headers(raw_headers: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise ValueError(f"Invalid header format {item!r}; expected 'Name: Value'")
        k, v = item.split(":", 1)
        parsed[k.strip()] = v.strip()
    return parsed


def _write_deliverables(report: ScanReport, formats_str: str, output_dir: Path) -> None:
    fmt_list = [f.strip().lower() for f in formats_str.split(",") if f.strip()]
    scan_id = report.report.scan_id
    writers = {
        "html": (f"{scan_id}.html", write_html, "HTML"),
        "json": (f"{scan_id}.json", write_json, "JSON"),
        "sarif": (f"{scan_id}.sarif", write_sarif, "SARIF 2.1.0"),
        "md": (f"{scan_id}.md", write_markdown, "Markdown"),
        "ocsf": (f"{scan_id}.ocsf.jsonl", write_ocsf, "OCSF JSONL"),
        "jsonl": (f"{scan_id}.ocsf.jsonl", write_ocsf, "OCSF JSONL"),
        "vex": (f"{scan_id}.vex.json", write_openvex, "OpenVEX"),
        "dojo": (f"{scan_id}.defectdojo.json", write_defectdojo, "DefectDojo JSON"),
    }
    for fmt in fmt_list:
        entry = writers.get(fmt)
        if entry is None:
            console.print(f"[yellow]Unknown output format: '{fmt}'[/yellow]")
            continue
        filename, writer_fn, label = entry
        out_file = writer_fn(report, output_dir / filename)
        console.print(f"[green]{label} report written:[/green] {out_file}")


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
    scan_config: Optional[Path] = typer.Option(None, "-c", "--scan-config", help="YAML file with reusable scan options."),
    target: list[str] = typer.Option([], "-t", "--target", help="Target IP, CIDR, hostname, or URL (repeatable)."),
    targets_file: Optional[Path] = typer.Option(None, "-T", "--targets-file", help="File containing authorized targets."),
    exclude: list[str] = typer.Option([], "-x", "--exclude", help="Target IP, CIDR, or host to exclude (repeatable)."),
    window: Optional[str] = typer.Option(None, "--window", help="Authorized assessment window label for the report."),
    profile: Optional[str] = typer.Option(None, "-p", "--profile", help="Cadence profile: passive | low-rate | standard."),
    plugins: Optional[str] = typer.Option(None, "--plugins", help="Comma-separated list of plugins to run."),
    exclude_plugins: Optional[str] = typer.Option(None, "--exclude-plugins", help="Comma-separated list of plugins to skip."),
    allow_intrusive: bool = typer.Option(False, "--allow-intrusive", help="Explicitly allow plugins marked as 'intrusive'."),
    ports: Optional[str] = typer.Option(None, "--ports", help="Custom port list/range for Nmap (e.g. '22,80,443,8000-8100')."),
    top_ports: Optional[int] = typer.Option(None, "--top-ports", help="Number of top ports to scan when --ports is omitted [default: 100]."),
    scan_type: Optional[str] = typer.Option(None, "--scan-type", help="Nmap scan type: connect (-sT) | syn (-sS)."),
    udp: bool = typer.Option(False, "--udp", help="Include Nmap UDP discovery (-sU)."),
    os_detect: bool = typer.Option(False, "--os-detect", help="Enable Nmap OS detection (-O)."),
    skip_ping: bool = typer.Option(False, "--skip-ping", help="Treat all hosts as online (Nmap -Pn)."),
    verbose: bool = typer.Option(False, "--verbose", help="Enable verbose scan progress and detailed output (includes Nmap -v)."),
    reason: bool = typer.Option(False, "--reason", help="Show detection reasons for ports, findings, and skipped checks (includes Nmap --reason)."),
    nmap_scripts: Optional[str] = typer.Option(None, "--nmap-scripts", help="Safe NSE scripts or categories for nmap_adapter."),
    auth_ssh: Optional[str] = typer.Option(None, "--auth-ssh", help="Enable authenticated mode via SSH (user@host)."),
    timeout: Optional[float] = typer.Option(None, "--timeout", help="Override HTTP timeout in seconds."),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", help="Override max concurrent requests."),
    rps: Optional[float] = typer.Option(None, "--rps", help="Override requests per second."),
    user_agent: Optional[str] = typer.Option(None, "--user-agent", help="Custom HTTP User-Agent string."),
    header: list[str] = typer.Option([], "-H", "--header", help="Custom HTTP header 'Name: Value' (repeatable)."),
    proxy: Optional[str] = typer.Option(None, "--proxy", help="Route HTTP traffic through proxy (e.g. http://127.0.0.1:8080)."),
    insecure: bool = typer.Option(False, "-k", "--insecure", help="Allow self-signed TLS certificates in HTTP checks."),
    no_dns_resolve: bool = typer.Option(False, "--no-dns-resolve", help="Skip DNS IP revalidation in ScopeGuard."),
    min_severity: Optional[Severity] = typer.Option(None, "--min-severity", help="Filter findings below this severity."),
    formats: Optional[str] = typer.Option(None, "-f", "--format", help="Output formats (comma-separated): html,json."),
    output_dir: Optional[Path] = typer.Option(None, "-o", "--output-dir", help="Directory for generated deliverables."),
    title: Optional[str] = typer.Option(None, "--title", help="Custom report title."),
    tlp: Optional[str] = typer.Option(None, "--tlp", help="TLP classification: CLEAR|GREEN|AMBER|AMBER+STRICT|RED."),
    soc_annex: bool = typer.Option(False, "--soc-annex", help="Include Section 7 (SOC Observability Annex) in the HTML report."),
    vex: Optional[Path] = typer.Option(None, "--vex", help="Apply OpenVEX document to mark confirmed non-affected findings."),
    json_stdout: bool = typer.Option(False, "--json-stdout", help="Print clean JSON report to stdout."),
    fail_on: Optional[Severity] = typer.Option(None, "--fail-on", help="Return exit code 1 if findings >= severity."),
    config_dir: Path = typer.Option(DEFAULT_CONFIG_DIR, "--config", help="Path to custom configuration directory."),
) -> None:
    """Run a vulnerability assessment against authorized targets."""
    try:
        cfg = _load_scan_config(scan_config)
        custom_headers = _parse_headers(list(cfg.get("headers", [])) + list(header))
    except (FileNotFoundError, ValueError) as exc:
        console.print(f"[red]Configuration error: {exc}[/red]")
        raise typer.Exit(code=2)

    all_targets = list(cfg.get("targets", [])) + list(target)
    if targets_file is not None:
        if not targets_file.is_file():
            console.print(f"[red]Targets file not found: {targets_file}[/red]")
            raise typer.Exit(code=2)
        all_targets.extend(
            line.strip() for line in targets_file.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
    all_targets = list(dict.fromkeys(all_targets))
    if not all_targets:
        console.print("[red]No targets specified. Use -t, -T, or --scan-config.[/red]")
        raise typer.Exit(code=2)

    all_excludes = list(cfg.get("exclude", [])) + list(exclude)
    eff_profile = profile or str(cfg.get("profile", "standard"))
    eff_window = window or str(cfg.get("window", "Unspecified"))
    eff_formats = formats or str(cfg.get("format", "html"))
    eff_output_dir = output_dir or Path(str(cfg.get("output_dir", "./artemis-reports")))
    eff_title = title or str(cfg.get("title", "Vulnerability Assessment Report"))
    eff_tlp = (tlp or str(cfg.get("tlp", "AMBER"))).upper()
    eff_scan_type: Literal["connect", "syn"] = (
        "syn" if (scan_type or cfg.get("scan_type", "connect")) == "syn" else "connect"
    )

    try:
        cadence = load_profile(eff_profile, config_dir=config_dir)
        if timeout is not None or "timeout" in cfg:
            cadence.timeout_sec = float(timeout if timeout is not None else cfg["timeout"])
        if concurrency is not None or "concurrency" in cfg:
            cadence.concurrency = int(concurrency if concurrency is not None else cfg["concurrency"])
        if rps is not None or "rps" in cfg:
            cadence.requests_per_second = float(rps if rps is not None else cfg["rps"])

        scope = ScopeGuard(authorized=all_targets, excluded=all_excludes)
        gate = NetworkGate(
            scope=scope,
            profile=cadence,
            resolve_dns=not (no_dns_resolve or bool(cfg.get("no_dns_resolve", False))),
            user_agent=user_agent or str(cfg.get("user_agent", "Artemis-Scanner/0.1")),
            custom_headers=custom_headers,
            proxy=proxy or cfg.get("proxy"),
            verify_tls=not (insecure or bool(cfg.get("insecure", False))),
        )
    except (FileNotFoundError, ScopeViolationError, ValueError) as exc:
        console.print(f"[red]Configuration error: {exc}[/red]")
        raise typer.Exit(code=2)

    pm = PluginManager(config_dir=config_dir)
    plugins_str = plugins if plugins is not None else cfg.get("plugins")
    excl_str = exclude_plugins if exclude_plugins is not None else cfg.get("exclude_plugins")
    selected_names = [p.strip() for p in str(plugins_str).split(",") if p.strip()] if plugins_str else None
    excluded_names = [p.strip() for p in str(excl_str).split(",") if p.strip()] if excl_str else None
    eff_intrusive = allow_intrusive or bool(cfg.get("allow_intrusive", False))

    runnable, skipped = pm.select(
        names=selected_names,
        exclude_names=excluded_names,
        allow_intrusive=eff_intrusive,
    )

    eff_verbose = verbose or bool(cfg.get("verbose", False))
    eff_reason = reason or bool(cfg.get("reason", False))

    ctx = ScanContext(
        targets=all_targets,
        gate=gate,
        config_dir=config_dir,
        allow_intrusive=eff_intrusive,
        nmap_scripts=nmap_scripts or cfg.get("nmap_scripts"),
        ports=ports or cfg.get("ports"),
        top_ports=top_ports if top_ports is not None else int(cfg.get("top_ports", 100)),
        scan_type=eff_scan_type,
        udp=udp or bool(cfg.get("udp", False)),
        os_detect=os_detect or bool(cfg.get("os_detect", False)),
        skip_ping=skip_ping or bool(cfg.get("skip_ping", False)),
        verbose=eff_verbose,
        reason=eff_reason,
        auth_ssh=auth_ssh or cfg.get("auth_ssh"),
    )

    async def _execute() -> tuple[list[Asset], list[Finding], list[NotTested], list[SOCObservabilityEntry]]:
        assets_acc: dict[str, Asset] = {}
        findings_acc: list[Finding] = []
        not_tested_acc: list[NotTested] = [
            NotTested(check=name, asset="all", reason=reason) for name, reason in skipped
        ]
        soc_acc: list[SOCObservabilityEntry] = []

        for idx, rec in enumerate(runnable):
            if idx > 0 and cadence.phase_delay_sec > 0:
                await asyncio.sleep(cadence.phase_delay_sec)
            if eff_verbose and not json_stdout:
                console.print(f"[dim]Running plugin:[/dim] [cyan]{rec.plugin.name}[/cyan]")
            res = await rec.plugin.run(ctx)
            for a in res.assets:
                assets_acc[a.address] = a
            findings_acc.extend(res.findings)
            not_tested_acc.extend(res.not_tested)
            soc_acc.extend(res.soc_entries)
            ctx.discovered_assets = list(assets_acc.values())
            if eff_verbose and not json_stdout:
                console.print(
                    f"[dim]  -> {rec.plugin.name}: {len(res.assets)} asset(s), "
                    f"{len(res.findings)} finding(s), {len(res.not_tested)} not tested[/dim]"
                )

        return list(assets_acc.values()), findings_acc, not_tested_acc, soc_acc

    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assets, findings, not_tested, soc_entries = asyncio.run(_execute())
    finished = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    db = ArtemisDB()
    findings.extend(correlate_asset_cpes(db, assets))
    findings = enrich_findings_from_db(db, findings)
    if min_severity is not None:
        findings = [f for f in findings if SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[min_severity]]

    scan_id = f"ART-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    tlp_val = eff_tlp if eff_tlp in {"CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"} else "AMBER"

    report = ScanReport(
        report=ReportMeta(
            title=eff_title,
            tlp=tlp_val,  # type: ignore[arg-type]
            scan_id=scan_id,
            profile=cadence.name,
            started_utc=started,
            finished_utc=finished,
            dataset_versions=db.get_provenance(),
            headline=f"Evaluated {len(all_targets)} target(s); identified {len(findings)} finding(s) across {len(assets)} asset(s).",
        ),
        scope=ScopeInfo(window=eff_window, authorized=all_targets, excluded=all_excludes),
        assets=assets,
        findings=findings,
        not_tested=not_tested,
        soc_observability=soc_entries if (soc_annex or bool(cfg.get("soc_annex", False))) else [],
    )
    if vex is not None and vex.is_file():
        apply_openvex(report, vex)
    db.save_scan(report)

    if json_stdout:
        typer.echo(render_json(report))
    else:
        _write_deliverables(report, eff_formats, eff_output_dir)
        print_summary(report, console=console, verbose=eff_verbose, show_reason=eff_reason)

    if fail_on is not None:
        highest = report.highest_severity()
        if highest is not None and SEVERITY_ORDER[highest] <= SEVERITY_ORDER[fail_on]:
            raise typer.Exit(code=1)


@app.command("import")
def import_cmd(
    input_file: Path = typer.Argument(..., help="External scanner report file to import."),
    source_format: str = typer.Option(..., "--from", help=f"Source format: {' | '.join(SUPPORTED_IMPORT_FORMATS)}."),
    formats: str = typer.Option("html", "-f", "--format", help="Output formats (comma-separated): html,json,sarif,md,ocsf,vex."),
    output_dir: Path = typer.Option(Path("./artemis-reports"), "-o", "--output-dir", help="Directory for generated deliverables."),
    enrich: bool = typer.Option(False, "--enrich", help="Correlate imported findings with local intel DB (KEV/EPSS/SSVC)."),
    vex: Optional[Path] = typer.Option(None, "--vex", help="Apply OpenVEX document to mark confirmed non-affected findings."),
    title: str = typer.Option("Imported Vulnerability Assessment Report", "--title", help="Custom report title."),
) -> None:
    """Import external scanner reports into Artemis and generate deliverables."""
    if not input_file.is_file():
        console.print(f"[red]Input file not found: {input_file}[/red]")
        raise typer.Exit(code=2)
    try:
        assets, findings = import_external_report(source_format, input_file)
    except Exception as exc:
        console.print(f"[red]Import failed: {exc}[/red]")
        raise typer.Exit(code=2)

    db = ArtemisDB()
    if enrich:
        findings.extend(correlate_asset_cpes(db, assets))
        findings = enrich_findings_from_db(db, findings)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    scan_id = f"ART-IMP-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    report = ScanReport(
        report=ReportMeta(
            title=title,
            scan_id=scan_id,
            profile=f"import:{source_format}",
            started_utc=now,
            finished_utc=now,
            dataset_versions=db.get_provenance() if enrich else {},
            headline=f"Imported {len(findings)} finding(s) across {len(assets)} asset(s) from {source_format}.",
        ),
        scope=ScopeInfo(authorized=[a.address for a in assets]),
        assets=assets,
        findings=findings,
    )
    if vex is not None and vex.is_file():
        apply_openvex(report, vex)
    db.save_scan(report)
    _write_deliverables(report, formats, output_dir)
    print_summary(report, console=console)


@app.command()
def diff(
    baseline: str = typer.Argument(..., help="Baseline scan ID (in DB) or JSON report file path."),
    current: str = typer.Argument(..., help="Current scan ID (in DB) or JSON report file path."),
    output_format: str = typer.Option("console", "-f", "--format", help="Output format: console | html | json | md."),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Write diff output to a file."),
) -> None:
    """Compare two scans using stable finding hashes (new, persistent, remediated)."""
    db = ArtemisDB()

    def _load(ref: str) -> ScanReport:
        p = Path(ref)
        if p.is_file():
            return ScanReport.model_validate_json(p.read_text(encoding="utf-8"))
        loaded = db.load_scan(ref)
        if loaded is None:
            raise FileNotFoundError(f"Scan '{ref}' not found as file or in local DB.")
        return loaded

    try:
        base_rep = _load(baseline)
        curr_rep = _load(current)
    except Exception as exc:
        console.print(f"[red]Diff error: {exc}[/red]")
        raise typer.Exit(code=2)

    result = compute_scan_diff(base_rep, curr_rep)
    fmt = output_format.strip().lower()
    if fmt == "html":
        out_path = output or Path(f"diff-{result.baseline_id}-to-{result.current_id}.html")
        write_diff_html(result, out_path)
        console.print(f"[green]HTML diff report written:[/green] {out_path}")
        return
    if fmt == "json":
        text = result.model_dump_json(indent=2)
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            typer.echo(text)
        return
    if fmt == "md":
        lines = [
            f"# Scan Diff: {result.baseline_id} -> {result.current_id}",
            f"- **New:** {len(result.new)}",
            f"- **Persistent:** {len(result.persistent)}",
            f"- **Remediated:** {len(result.remediated)}",
        ]
        text = "\n".join(lines) + "\n"
        if output:
            output.write_text(text, encoding="utf-8")
        else:
            typer.echo(text)
        return

    console.print(f"\n[bold]Scan Diff:[/bold] {result.baseline_id} -> {result.current_id}")
    console.print(f"[red]New:[/red] {len(result.new)} | [yellow]Persistent:[/yellow] {len(result.persistent)} | [green]Remediated:[/green] {len(result.remediated)}")


@app.command("update-db")
def update_db(
    sources: Optional[str] = typer.Option(None, "--sources", help="Comma-separated sources: kev,epss,debian [default: all]."),
    debian_release: str = typer.Option("bookworm", "--debian-release", help="Debian release codename [default: bookworm]."),
) -> None:
    """Synchronize local vulnerability intelligence databases."""
    src_list = [s.strip().lower() for s in sources.split(",") if s.strip()] if sources else None
    db = ArtemisDB()
    try:
        counts = asyncio.run(update_intelligence_db(db, sources=src_list, debian_release=debian_release))
        for k, v in counts.items():
            console.print(f"[green]Synced {k}:[/green] {v} record(s)")
    except Exception as exc:
        console.print(f"[red]Intelligence sync failed: {exc}[/red]")
        raise typer.Exit(code=2)


@app.command("export-db")
def export_db(
    output_bundle: Path = typer.Argument(..., help="Output .tar.gz bundle path."),
) -> None:
    """Export local intelligence database bundle with SHA-256 manifest."""
    db = ArtemisDB()
    bundle, manifest = export_db_bundle(db, output_bundle)
    console.print(f"[green]Exported bundle:[/green] {bundle}")
    console.print(f"[green]SHA-256 manifest:[/green] {manifest}")


@app.command("import-db")
def import_db(
    input_bundle: Path = typer.Argument(..., help="Input .tar.gz bundle path."),
) -> None:
    """Verify SHA-256 hash and import an offline intelligence database bundle."""
    db = ArtemisDB()
    try:
        digest = import_db_bundle(input_bundle, db.db_path)
        console.print(f"[green]Imported verified bundle (SHA-256: {digest[:16]}...)[/green]")
    except Exception as exc:
        console.print(f"[red]Import failed: {exc}[/red]")
        raise typer.Exit(code=2)


@app.command()
def purge(
    older_than: int = typer.Option(30, "--older-than", help="Delete scans older than N days."),
    all_scans: bool = typer.Option(False, "--all", help="Delete all stored scan artifacts."),
) -> None:
    """Securely remove stored scan artifacts older than retention policy."""
    db = ArtemisDB()
    removed = db.purge_scans(older_than_days=older_than, delete_all=all_scans)
    console.print(f"[green]Purged {removed} scan record(s).[/green]")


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
