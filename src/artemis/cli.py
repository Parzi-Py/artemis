"""Artemis CLI entry point (English by default)."""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Optional

import typer
import yaml
from rich.console import Console
from rich.table import Table

from artemis import SCHEMA_VERSION, __version__
from artemis.core.ai_client import AIClient
from artemis.decision.vex import apply_openvex, write_openvex
from artemis.intel.matcher import correlate_asset_cpes, enrich_findings_from_db, lookup_cpes_in_nvd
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
    help=(
        "Artemis — Modular, non-destructive vulnerability assessment & consolidation platform for Kali Linux.\n\n"
        "Capabilities:\n"
        "  • Discovery & Analysis: passive OSINT (crt.sh/DNS), Nmap (-oX), web/WAF fingerprinting, TLS/SSL, HTTP YAML rules, Nuclei, and SSH package checks.\n"
        "  • Multi-Tool Consolidation: import Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0, and Greenbone XML.\n"
        "  • Backport-Aware Intelligence: local cache for CISA KEV, FIRST EPSS, Debian Security Tracker, and CPE correlation with SSVC prioritization.\n"
        "  • Passive Advisory Correlation: read-only cross-reference against CISA KEV, high EPSS thresholds, and local security advisories.\n"
        "  • Local-Credential AI Triage: Gemini / Claude / DeepSeek via local env vars for false-positive analysis and remediation guidance.\n"
        "  • Deliverables: formal self-contained HTML (default), JSON, SARIF 2.1.0, Markdown, OCSF JSONL, OpenVEX, and DefectDojo JSON."
    ),
    epilog=(
        "Examples:\n"
        "  artemis plugins list\n"
        "  artemis update-db\n"
        "  artemis scan -t 192.168.56.10 --ports 22,80,443 --verbose --reason -o ./reports\n"
        "  artemis import --from nmap-xml scan.xml --enrich -f html,sarif,dojo -o ./reports\n"
        "  artemis diff ./reports/BASE.json ./reports/CURR.json -f html -o ./diff.html\n"
        "  artemis ai-analyze ./reports/scan.json --provider claude\n\n"
        "Exit Codes: 0 = OK | 1 = Findings >= --fail-on threshold | 2 = Config/scope/runtime error"
    ),
    context_settings={"help_option_names": ["-h", "--help"]},
    no_args_is_help=True,
)
plugins_app = typer.Typer(
    help="List, inspect, or validate built-in, entry-point, and drop-in plugins (~/.config/artemis/plugins/).",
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


def _parse_csv(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [x.strip() for x in str(raw).split(",") if x.strip()]


def _merge_asset(acc: dict[str, Asset], incoming: Asset) -> None:
    """Merge discovered attributes into an existing Asset without overwriting OS/services/CPEs."""
    key = incoming.address
    if key not in acc:
        for existing in acc.values():
            if existing.name == incoming.name or existing.address == incoming.name or existing.name == incoming.address:
                key = existing.address
                break
    if key not in acc:
        acc[key] = incoming
        return

    cur = acc[key]
    if cur.os == "Unknown" and incoming.os != "Unknown":
        cur.os = incoming.os
    if incoming.services:
        cur.services = list(dict.fromkeys([*cur.services, *incoming.services]))
    if incoming.cpe:
        cur.cpe = sorted(set([*cur.cpe, *incoming.cpe]))
    if incoming.technologies:
        cur.technologies = sorted(set([*cur.technologies, *incoming.technologies]))
    if incoming.waf_detected and not cur.waf_detected:
        cur.waf_detected = incoming.waf_detected


def _write_deliverables(
    report: ScanReport,
    formats_str: str,
    output_dir: Path,
    *,
    name: str | None = None,
) -> None:
    fmt_list = [f.strip().lower() for f in formats_str.split(",") if f.strip()]
    base = Path(name).name if name else report.report.scan_id
    if base.endswith((".html", ".json", ".sarif", ".md", ".jsonl", ".vex")):
        base = Path(base).stem
    writers = {
        "html": (f"{base}.html", write_html, "HTML"),
        "json": (f"{base}.json", write_json, "JSON"),
        "sarif": (f"{base}.sarif", write_sarif, "SARIF 2.1.0"),
        "md": (f"{base}.md", write_markdown, "Markdown"),
        "ocsf": (f"{base}.ocsf.jsonl", write_ocsf, "OCSF JSONL"),
        "jsonl": (f"{base}.ocsf.jsonl", write_ocsf, "OCSF JSONL"),
        "vex": (f"{base}.vex.json", write_openvex, "OpenVEX"),
        "dojo": (f"{base}.defectdojo.json", write_defectdojo, "DefectDojo JSON"),
    }
    for fmt in fmt_list:
        entry = writers.get(fmt)
        if entry is None:
            console.print(f"[yellow]Unknown output format: '{fmt}'[/yellow]")
            continue
        filename, writer_fn, label = entry
        out_file = writer_fn(report, output_dir / filename)
        console.print(f"[green]{label} report written:[/green] {out_file}")


def _run_ai_analysis(
    report: ScanReport,
    provider: str,
    prompt: str,
    output_dir: Path,
    base_name: str,
    *,
    model: str | None = None,
    output_path: Path | None = None,
    write_console: bool = True,
    quiet: bool = False,
) -> Path | None:
    """Run defensive AI triage against an already-built ScanReport and write Markdown output."""
    try:
        client = AIClient(provider=provider, model=model)
        report_dict = json.loads(render_json(report))
        result = client.analyze_report(report_dict, prompt)
    except Exception as exc:
        if not quiet:
            console.print(f"[red]AI analysis failed:[/red] {exc}")
        return None

    out_path = output_path or (output_dir / f"{base_name}.ai-analysis.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        f"# AI Defensive Triage — {report.report.scan_id}\n\n"
        f"- **Provider:** {result.provider}\n"
        f"- **Model:** {result.model}\n"
        f"- **Prompt:** {prompt}\n\n"
        f"> Generated by AI. Requires manual verification before operational use.\n\n"
        f"---\n\n"
    )
    out_path.write_text(header + result.content + "\n", encoding="utf-8")
    if not quiet:
        console.print(f"[green]AI analysis written:[/green] {out_path}")
        if write_console:
            console.print(result.content)
    return out_path


@app.callback()
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False, "-v", "--version", callback=_version_callback, is_eager=True,
        help="Show Artemis version and schema version, then exit.",
    ),
    no_update_db: bool = typer.Option(
        False, "--no-update-db",
        help="Skip automatic intelligence DB synchronization before running the command.",
    ),
) -> None:
    """Artemis root CLI callback."""
    subcmd = ctx.invoked_subcommand
    if no_update_db or subcmd in {None, "update-db", "import-db", "export-db", "purge"}:
        return
    quiet_stdout = "--json-stdout" in sys.argv
    try:
        db = ArtemisDB()
        if not db.needs_daily_sync():
            return
        if not quiet_stdout:
            console.print("[dim]Syncing intelligence DB (KEV/EPSS/Debian)...[/dim]")
        asyncio.run(update_intelligence_db(db))
    except Exception as exc:
        if not quiet_stdout:
            console.print(f"[yellow]Warning: automatic DB sync skipped ({exc}). Using local cache.[/yellow]")


@app.command(
    epilog=(
        "Tool Integrations (built-in):\n"
        "  • Nmap (-sV is ALWAYS automatic—do NOT pass -sV): --ports, --top-ports, --scan-type, --udp, --os-detect, --skip-ping, --nmap-scripts, --reason\n"
        "  • Web/TLS (require http:// or https:// in -t): web-fp (whatweb + wafw00f), tls-adapter (testssl.sh + Python SSL), http-rules, nuclei\n"
        "  • Auth SSH: --auth-ssh user@host (Debian/Ubuntu dpkg-query backport check)\n"
        "  • Proxy (Burp/ZAP): --proxy http://127.0.0.1:8080 -k\n"
        "  • Passive Advisory Correlation: advisory-correlator (read-only KEV/EPSS & local advisories)\n"
        "  • Local-Credential AI Triage: --ai-provider gemini|claude|deepseek [--ai-model ...] [--ai-prompt \"...\"]\n\n"
        "Common Pitfalls:\n"
        "  • Do NOT pass raw Nmap flags like -sV (Artemis runs -sV automatically).\n"
        "  • --os-detect and --scan-type syn require root: use 'sudo $(which artemis) scan ...'\n"
        "  • -o/--output-dir is a FOLDER, not a filename! Use -n/--name for the filename:\n"
        "      Wrong: artemis scan -t 10.0.0.1 -o ./out/report.html\n"
        "      Right: artemis scan -t 10.0.0.1 -o ./out -n report\n"
        "  • -p is --profile (NOT ports!). Use --ports for ports.\n\n"
        "Examples:\n"
        "  artemis scan -t http://127.0.0.1:3000 -p standard -f html,json -o ./reports -n local-lab\n"
        "  sudo $(which artemis) scan -t https://lab.local --os-detect --scan-type syn --nmap-scripts vuln -o ./reports -n full --verbose --reason\n"
        "  artemis scan -t 192.168.56.10 --ports 22,80,443,8000-8100 --verbose --reason -o ./reports\n"
        "  artemis scan -t 192.168.56.10 -p low-rate --ai-provider claude --ai-prompt \"Filter false positives and prioritize remediation\" -o ./reports\n"
        "  artemis scan -c lab.yaml --fail-on high --json-stdout > report.json"
    )
)
def scan(
    scan_config: Optional[Path] = typer.Option(None, "-c", "--scan-config", rich_help_panel="Target & Scope", help="YAML file with reusable scan options (CLI flags override file values)."),
    target: list[str] = typer.Option([], "-t", "--target", rich_help_panel="Target & Scope", help="Target IP, CIDR, hostname, or http(s):// URL (repeat -t for multiple; URLs enable web/TLS plugins)."),
    targets_file: Optional[Path] = typer.Option(None, "-T", "--targets-file", rich_help_panel="Target & Scope", help="File containing authorized targets (one per line; # comments ignored)."),
    exclude: list[str] = typer.Option([], "-x", "--exclude", rich_help_panel="Target & Scope", help="Target IP, CIDR, or host to always exclude (repeatable)."),
    window: Optional[str] = typer.Option(None, "--window", rich_help_panel="Target & Scope", help="Authorized assessment window label shown in the report."),
    profile: Optional[str] = typer.Option(None, "-p", "--profile", rich_help_panel="Profiles & Plugins", help="Cadence/profile name (NOT ports): passive | low-rate | standard | stealth-low | stealth-mid | stealth-high [default: standard]."),
    plugins: Optional[str] = typer.Option(None, "--plugins", rich_help_panel="Profiles & Plugins", help="Comma-separated plugins to run (e.g. nmap-discovery,http-rules,tls-adapter)."),
    exclude_plugins: Optional[str] = typer.Option(None, "--exclude-plugins", rich_help_panel="Profiles & Plugins", help="Comma-separated plugins to skip (e.g. passive-ct)."),
    allow_intrusive: bool = typer.Option(False, "--allow-intrusive", rich_help_panel="Profiles & Plugins", help="Explicitly allow plugins or templates marked as 'intrusive'."),
    ports: Optional[str] = typer.Option(None, "--ports", rich_help_panel="Discovery, Nmap & Auth", help="Specific ports or ranges for Nmap (e.g. '22,80,443,8000-8100')."),
    top_ports: Optional[int] = typer.Option(None, "--top-ports", rich_help_panel="Discovery, Nmap & Auth", help="Number of top ports to scan when --ports is omitted [default: 100]."),
    scan_type: Optional[str] = typer.Option(None, "--scan-type", rich_help_panel="Discovery, Nmap & Auth", help="Nmap TCP scan type: connect (-sT, no root) | syn (-sS, requires root) [default: connect]."),
    udp: bool = typer.Option(False, "--udp", rich_help_panel="Discovery, Nmap & Auth", help="Include Nmap UDP port discovery (-sU)."),
    os_detect: bool = typer.Option(False, "--os-detect", rich_help_panel="Discovery, Nmap & Auth", help="Enable Nmap OS fingerprinting (-O)."),
    skip_ping: bool = typer.Option(False, "--skip-ping", rich_help_panel="Discovery, Nmap & Auth", help="Treat all hosts as online without ICMP ping (Nmap -Pn)."),
    verbose: bool = typer.Option(False, "--verbose", rich_help_panel="Discovery, Nmap & Auth", help="Show per-plugin progress, Nmap -v, and Controls Not Tested table in console."),
    reason: bool = typer.Option(False, "--reason", rich_help_panel="Discovery, Nmap & Auth", help="Show port state reasons (Nmap --reason), evidence types, and skipped reasons."),
    nmap_scripts: Optional[str] = typer.Option(None, "--nmap-scripts", rich_help_panel="Discovery, Nmap & Auth", help="Safe NSE scripts or categories passed to nmap-discovery."),
    auth_ssh: Optional[str] = typer.Option(None, "--auth-ssh", rich_help_panel="Discovery, Nmap & Auth", help="Enable authenticated Debian/Ubuntu package inventory via SSH (user@host)."),
    timeout: Optional[float] = typer.Option(None, "--timeout", rich_help_panel="Network & HTTP Overrides", help="Override profile HTTP timeout in seconds."),
    concurrency: Optional[int] = typer.Option(None, "--concurrency", rich_help_panel="Network & HTTP Overrides", help="Override profile max concurrent requests."),
    rps: Optional[float] = typer.Option(None, "--rps", rich_help_panel="Network & HTTP Overrides", help="Override profile requests per second."),
    user_agent: Optional[str] = typer.Option(None, "--user-agent", rich_help_panel="Network & HTTP Overrides", help="Custom HTTP User-Agent string."),
    header: list[str] = typer.Option([], "-H", "--header", rich_help_panel="Network & HTTP Overrides", help="Custom HTTP header 'Name: Value' (repeatable)."),
    proxy: Optional[str] = typer.Option(None, "--proxy", rich_help_panel="Network & HTTP Overrides", help="Route HTTP traffic through proxy (e.g. http://127.0.0.1:8080 for Burp/ZAP)."),
    insecure: bool = typer.Option(False, "-k", "--insecure", rich_help_panel="Network & HTTP Overrides", help="Allow self-signed TLS certificates in HTTP checks."),
    no_dns_resolve: bool = typer.Option(False, "--no-dns-resolve", rich_help_panel="Network & HTTP Overrides", help="Skip DNS IP revalidation in ScopeGuard."),
    no_nvd: bool = typer.Option(False, "--no-nvd", rich_help_panel="Network & HTTP Overrides", help="Skip live NVD 2.0 API lookup for discovered CPEs (use local cache only)."),
    min_severity: Optional[Severity] = typer.Option(None, "--min-severity", rich_help_panel="Deliverables & CI/CD", help="Filter findings below this severity (critical|high|medium|low|info)."),
    formats: Optional[str] = typer.Option(None, "-f", "--format", rich_help_panel="Deliverables & CI/CD", help="Output formats (comma-separated): html,json,sarif,md,ocsf,jsonl,vex,dojo [default: html]."),
    output_dir: Optional[Path] = typer.Option(None, "-o", "--output-dir", rich_help_panel="Deliverables & CI/CD", help="FOLDER path (not filename!) for deliverables [default: ./artemis-reports]. Use -n for filename."),
    name: Optional[str] = typer.Option(None, "-n", "--name", rich_help_panel="Deliverables & CI/CD", help="Custom base filename WITHOUT extension (e.g. -n my-scan -> my-scan.html). Defaults to scan_id."),
    title: Optional[str] = typer.Option(None, "--title", rich_help_panel="Deliverables & CI/CD", help="Custom report title."),
    tlp: Optional[str] = typer.Option(None, "--tlp", rich_help_panel="Deliverables & CI/CD", help="TLP classification: CLEAR | GREEN | AMBER | AMBER+STRICT | RED [default: AMBER]."),
    soc_annex: bool = typer.Option(False, "--soc-annex", rich_help_panel="Deliverables & CI/CD", help="Include Section 7 (SOC Observability Annex) in HTML and SARIF outputs."),
    vex: Optional[Path] = typer.Option(None, "--vex", rich_help_panel="Deliverables & CI/CD", help="Apply OpenVEX document to mark confirmed non-affected findings."),
    json_stdout: bool = typer.Option(False, "--json-stdout", rich_help_panel="Deliverables & CI/CD", help="Print clean JSON report to stdout (disables formatted console output)."),
    fail_on: Optional[Severity] = typer.Option(None, "--fail-on", rich_help_panel="Deliverables & CI/CD", help="Exit with code 1 if any finding >= severity (for CI/CD gates)."),
    config_dir: Path = typer.Option(DEFAULT_CONFIG_DIR, "--config", rich_help_panel="Deliverables & CI/CD", help="Path to custom configuration directory [default: ~/.config/artemis]."),
    # --- Local-credential AI defensive triage ---
    ai_provider: str = typer.Option("", "--ai-provider", rich_help_panel="AI Defensive Triage", help="AI analysis provider: gemini | claude | deepseek (reads local env vars)."),
    ai_model: Optional[str] = typer.Option(None, "--ai-model", rich_help_panel="AI Defensive Triage", help="Override default AI model name for --ai-provider."),
    ai_prompt: str = typer.Option("", "--ai-prompt", rich_help_panel="AI Defensive Triage", help="Custom prompt for AI triage of the generated report."),
    ai_output: Optional[Path] = typer.Option(None, "--ai-output", rich_help_panel="AI Defensive Triage", help="Custom output path for AI analysis Markdown (default: <output-dir>/<name>.ai-analysis.md)."),
) -> None:
    """Run a vulnerability assessment against authorized targets, correlate with local intelligence, and generate deliverables."""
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
    eff_name = name or cfg.get("name")
    if eff_output_dir.suffix.lower() in {".html", ".json", ".sarif", ".md", ".jsonl", ".vex"}:
        console.print(
            f"[red]Error:[/red] -o/--output-dir expects a FOLDER, not a filename ('{eff_output_dir}').\n"
            f"[yellow]Use:[/yellow] -o {eff_output_dir.parent} -n {eff_output_dir.stem}"
        )
        raise typer.Exit(code=2)
    if any(ch.isdigit() for ch in eff_profile) and eff_profile not in {"passive", "low-rate", "standard", "stealth-low", "stealth-mid", "stealth-high"}:
        console.print(
            f"[red]Error:[/red] -p/--profile expects a profile name (e.g. standard, low-rate, passive), not '{eff_profile}'.\n"
            f"[yellow]To target specific ports, use:[/yellow] --ports {eff_profile}"
        )
        raise typer.Exit(code=2)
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

    # --- AI triage flags ---
    eff_ai_provider = (ai_provider or str(cfg.get("ai_provider", ""))).strip().lower()
    eff_ai_model = (ai_model or str(cfg.get("ai_model", ""))).strip() or None
    eff_ai_prompt = ai_prompt or str(cfg.get("ai_prompt", ""))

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
        excluded=all_excludes,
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
        ai_provider=eff_ai_provider or None,
        ai_model=eff_ai_model,
        ai_prompt=eff_ai_prompt or None,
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
                _merge_asset(assets_acc, a)
            findings_acc.extend(res.findings)
            not_tested_acc.extend(res.not_tested)
            soc_acc.extend(res.soc_entries)
            ctx.discovered_assets = list(assets_acc.values())
            ctx.findings = list(findings_acc)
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
    if not no_nvd and not bool(cfg.get("no_nvd", False)):
        asyncio.run(lookup_cpes_in_nvd(db, assets))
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
        _write_deliverables(report, eff_formats, eff_output_dir, name=eff_name)
        print_summary(report, console=console, verbose=eff_verbose, show_reason=eff_reason)

    # --- Optional AI defensive triage of the generated report ---
    if eff_ai_provider:
        base_ai = Path(eff_name).stem if eff_name else report.report.scan_id
        ai_prompt_text = eff_ai_prompt or (
            "Analyze this vulnerability report: identify likely false positives, "
            "prioritize risk using SSVC/KEV/EPSS, and recommend non-destructive "
            "verification and remediation steps."
        )
        _run_ai_analysis(
            report,
            eff_ai_provider,
            ai_prompt_text,
            eff_output_dir,
            base_ai,
            model=eff_ai_model,
            output_path=ai_output,
            write_console=not json_stdout and ai_output is None,
            quiet=json_stdout,
        )

    if fail_on is not None:
        highest = report.highest_severity()
        if highest is not None and SEVERITY_ORDER[highest] <= SEVERITY_ORDER[fail_on]:
            raise typer.Exit(code=1)


@app.command(
    "ai-analyze",
    epilog=(
        "Environment variables (local terminal only):\n"
        "  GEMINI_API_KEY | ANTHROPIC_API_KEY | DEEPSEEK_API_KEY\n\n"
        "Examples:\n"
        "  export ANTHROPIC_API_KEY='sk-ant-...'\n"
        "  artemis ai-analyze ./reports/scan.json --provider claude\n"
        "  artemis ai-analyze ./reports/scan.json --provider gemini -o ./reports/ai.md"
    ),
)
def ai_analyze(
    report: Path = typer.Argument(..., exists=True, help="Path to an Artemis JSON report file."),
    provider: str = typer.Option(..., "--provider", help="AI provider: gemini | claude | deepseek."),
    prompt: str = typer.Option(
        "Analyze this vulnerability report: identify likely false positives, prioritize risk "
        "using SSVC/KEV/EPSS, and provide non-destructive verification and remediation guidance.",
        "--prompt",
        help="Prompt sent to the AI provider.",
    ),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Output Markdown file path."),
    model: Optional[str] = typer.Option(None, "--model", help="Override default model name."),
) -> None:
    """Run local-credentialed AI analysis over an Artemis JSON report."""
    try:
        report_data = json.loads(report.read_text(encoding="utf-8"))
    except Exception as exc:
        console.print(f"[red]Failed to read report JSON: {exc}[/red]")
        raise typer.Exit(code=2)

    try:
        client = AIClient(provider=provider, model=model)
        result = client.analyze_report(report_data, prompt)
    except Exception as exc:
        console.print(f"[red]AI analysis failed: {exc}[/red]")
        raise typer.Exit(code=2)

    out_path = output or report.with_suffix(".ai-analysis.md")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        f"# AI Analysis — {report.name}\n\n"
        f"- **Provider:** {result.provider}\n"
        f"- **Model:** {result.model}\n"
        f"- **Prompt:** {prompt}\n\n"
        f"> Generated by AI. Requires manual verification before operational use.\n\n"
        f"---\n\n"
        f"{result.content}\n",
        encoding="utf-8",
    )
    console.print(f"[green]AI analysis written:[/green] {out_path}")


@app.command(
    "import",
    epilog=(
        "Supported External Tools (--from):\n"
        "  nmap-xml | nuclei-jsonl | testssl-json | zap-json | burp-xml | sarif | greenbone\n\n"
        "Examples:\n"
        "  artemis import --from nmap-xml scan.xml --enrich -f html,sarif,dojo -o ./reports -n nmap-merged\n"
        "  artemis import --from nuclei-jsonl findings.jsonl --enrich -f html -o ./reports\n"
        "  artemis import --from zap-json zap.json --vex verified.vex.json -f html -o ./reports\n"
        "  artemis import --from burp-xml burp.xml -f html,dojo -o ./reports\n"
        "  artemis import --from greenbone openvas.xml --enrich -f html -o ./reports"
    ),
)
def import_cmd(
    input_file: Path = typer.Argument(..., help="External scanner report file to import."),
    source_format: str = typer.Option(..., "--from", help=f"Source format: {' | '.join(SUPPORTED_IMPORT_FORMATS)}."),
    formats: str = typer.Option("html", "-f", "--format", help="Output formats (comma-separated): html,json,sarif,md,ocsf,jsonl,vex,dojo [default: html]."),
    output_dir: Path = typer.Option(Path("./artemis-reports"), "-o", "--output-dir", help="Directory for generated deliverables [default: ./artemis-reports]."),
    name: Optional[str] = typer.Option(None, "-n", "--name", help="Custom base filename for output reports (defaults to scan_id)."),
    enrich: bool = typer.Option(False, "--enrich", help="Correlate imported assets/CVEs with local intel DB (cve_cache, KEV, EPSS, SSVC)."),
    vex: Optional[Path] = typer.Option(None, "--vex", help="Apply OpenVEX document to mark confirmed non-affected findings."),
    title: str = typer.Option("Imported Vulnerability Assessment Report", "--title", help="Custom report title."),
) -> None:
    """Import external scanner reports, normalize findings, optionally enrich with local intel, and export deliverables."""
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
        asyncio.run(lookup_cpes_in_nvd(db, assets))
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
    _write_deliverables(report, formats, output_dir, name=name)
    print_summary(report, console=console)


@app.command(
    epilog=(
        "Examples:\n"
        "  artemis diff ./reports/BASE.json ./reports/CURR.json\n"
        "  artemis diff ./reports/BASE.json ./reports/CURR.json -f html -o ./diff.html"
    )
)
def diff(
    baseline: str = typer.Argument(..., help="Baseline scan ID (in local DB) or JSON report file path."),
    current: str = typer.Argument(..., help="Current scan ID (in local DB) or JSON report file path."),
    output_format: str = typer.Option("console", "-f", "--format", help="Output format: console | html | json | md [default: console]."),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Write diff output to a specific file."),
) -> None:
    """Compare two scans using stable finding hashes to identify new, persistent, and remediated findings."""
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