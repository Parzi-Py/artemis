"""Safe Nmap XML (-oX) wrapper plugin for port, service, and CPE discovery.

Modified to honor stealth profile parameters (timing, decoys, source port,
randomize hosts, max rate, max retries). Protocol manipulation flags
(-f, --mtu, --ttl, --spoof-mac, --badsum) are intentionally NOT supported.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from artemis.models import (
    Asset,
    Confidence,
    Finding,
    FindingStatus,
    NotTested,
    SOCObservabilityEntry,
    Severity,
)
from artemis.plugins.base import PluginBase, PluginResult, ScanContext
from artemis.storage.redaction import redact_text

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def _target_for_nmap(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target


def parse_nmap_xml_full(xml_text: str) -> tuple[list[Asset], list[Finding]]:
    """Parse Nmap -oX XML output into normalized Asset and NSE Finding objects."""
    assets: list[Asset] = []
    findings: list[Finding] = []
    root = ET.fromstring(xml_text)
    nse_counter = 1

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.attrib.get("state") != "up":
            continue
        addr_el = host.find("address")
        address = addr_el.attrib.get("addr", "unknown") if addr_el is not None else "unknown"
        hostname_el = host.find("hostnames/hostname")
        name = hostname_el.attrib.get("name", address) if hostname_el is not None else address

        os_name = "Unknown"
        osmatch = host.find("os/osmatch")
        if osmatch is not None:
            os_name = osmatch.attrib.get("name", "Unknown")

        services: list[str] = []
        cpes: list[str] = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            port_id = port.attrib.get("portid", "")
            proto = port.attrib.get("protocol", "tcp")
            port_reason = state.attrib.get("reason", "")
            svc = port.find("service")
            svc_name = svc.attrib.get("name", "unknown") if svc is not None else "unknown"
            product = svc.attrib.get("product", "") if svc is not None else ""
            version = svc.attrib.get("version", "") if svc is not None else ""
            label = f"{port_id}/{proto} {svc_name}"
            if product:
                label += f" ({product} {version})".rstrip() + (")" if not version else "")
            if port_reason:
                label += f" [{port_reason}]"
            services.append(label.strip())
            if svc is not None:
                for cpe_el in svc.findall("cpe"):
                    if cpe_el.text:
                        cpes.append(cpe_el.text.strip())

            for script_el in port.findall("script"):
                script_id = script_el.attrib.get("id", "nse-script")
                output = script_el.attrib.get("output", "").strip()
                if not output or "NOT VULNERABLE" in output.upper():
                    continue
                cves = sorted({c.upper() for c in _CVE_RE.findall(output)})
                is_vuln = bool(cves) or "VULNERABLE" in output.upper()
                if not is_vuln:
                    continue
                findings.append(
                    Finding(
                        id=f"NSE-{nse_counter:03d}",
                        title=f"Nmap NSE ({script_id}): {', '.join(cves[:3]) if cves else 'Potential Vulnerability'}",
                        severity=Severity.HIGH if cves else Severity.MEDIUM,
                        status=FindingStatus.VERIFY,
                        confidence=Confidence.MEDIUM,
                        source_plugin="nmap-discovery",
                        evidence_type=f"Nmap NSE Script ({script_id})",
                        asset=name,
                        location=f"{address}:{port_id}/{proto}",
                        cve=cves,
                        description=f"Nmap NSE script '{script_id}' reported a potential vulnerability on {port_id}/{proto}.",
                        evidence=redact_text(output),
                        remediation="Verify the service version/patch status and apply vendor security updates.",
                    )
                )
                nse_counter += 1

        for script_el in host.findall("hostscript/script"):
            script_id = script_el.attrib.get("id", "nse-hostscript")
            output = script_el.attrib.get("output", "").strip()
            cves = sorted({c.upper() for c in _CVE_RE.findall(output)})
            if output and (cves or "VULNERABLE" in output.upper()):
                findings.append(
                    Finding(
                        id=f"NSE-{nse_counter:03d}",
                        title=f"Nmap NSE ({script_id}): {', '.join(cves[:3]) if cves else 'Host Vulnerability'}",
                        severity=Severity.HIGH if cves else Severity.MEDIUM,
                        status=FindingStatus.VERIFY,
                        confidence=Confidence.MEDIUM,
                        source_plugin="nmap-discovery",
                        evidence_type=f"Nmap NSE Host Script ({script_id})",
                        asset=name,
                        location=address,
                        cve=cves,
                        description=f"Nmap host script '{script_id}' reported a potential vulnerability.",
                        evidence=redact_text(output),
                        remediation="Verify host configuration and apply vendor patches.",
                    )
                )
                nse_counter += 1

        assets.append(
            Asset(
                id=f"asset-{address}",
                name=name,
                address=address,
                os=os_name,
                services=services,
                cpe=sorted(set(cpes)),
            )
        )
    return assets, findings


def parse_nmap_xml(xml_text: str) -> list[Asset]:
    """Parse Nmap -oX XML output into normalized Asset objects."""
    assets, _ = parse_nmap_xml_full(xml_text)
    return assets


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def build_nmap_command(
    ctx: ScanContext,
    targets: list[str],
    *,
    is_root: bool | None = None,
) -> list[str]:
    """Build a safe Nmap argument list from ScanContext (no shell=True).

    Automatically avoids Nmap flag combinations that require root or conflict
    (e.g. -sT with -D) so discovery still succeeds cleanly.
    """
    privileged = _is_root() if is_root is None else is_root
    profile = ctx.gate.profile
    has_decoys = bool(getattr(profile, "nmap_decoys", None)) and privileged

    if (ctx.scan_type == "syn" or has_decoys) and privileged:
        scan_flag = "-sS"
    else:
        scan_flag = "-sT"

    cmd = ["nmap", scan_flag, "-sV"]
    if ctx.udp and privileged:
        cmd.append("-sU")
    if ctx.os_detect and privileged:
        cmd.extend(["-O", "--osscan-guess"])
    if ctx.skip_ping:
        cmd.append("-Pn")
    if ctx.verbose:
        cmd.append("-v")
    if ctx.reason:
        cmd.append("--reason")
    if ctx.ports:
        cmd.extend(["-p", ctx.ports])
    else:
        cmd.extend(["--top-ports", str(ctx.top_ports)])
    cmd.extend(["-oX", "-"])

    # --- Profile timing & rate parameters ---
    if getattr(profile, "nmap_timing", None):
        cmd.append(profile.nmap_timing)
    if has_decoys:
        cmd.extend(["-D", profile.nmap_decoys])
    if getattr(profile, "nmap_source_port", None) and privileged:
        cmd.extend(["--source-port", str(profile.nmap_source_port)])
    if getattr(profile, "nmap_randomize_hosts", False):
        cmd.append("--randomize-hosts")
    if getattr(profile, "nmap_max_rate", None):
        cmd.extend(["--max-rate", str(profile.nmap_max_rate)])
    if getattr(profile, "nmap_max_retries", None) is not None:
        cmd.extend(["--max-retries", str(profile.nmap_max_retries)])
    # Explicitly NOT passed: -f, --mtu, --ttl, --spoof-mac, --badsum

    if ctx.nmap_scripts:
        cmd.extend(["--script", ctx.nmap_scripts])
    if ctx.excluded:
        clean_excl = [_target_for_nmap(e) for e in ctx.excluded if e.strip()]
        if clean_excl:
            cmd.extend(["--exclude", ",".join(clean_excl)])
    cmd.extend(targets)
    return cmd


class NmapAdapterPlugin(PluginBase):
    name = "nmap-discovery"
    version = "0.2.0"
    description = "Service, version, and CPE discovery via Nmap (-oX) respecting cadence and port options."
    category = "discovery"
    safety = "safe"
    requires_binaries = ["nmap"]

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        if not ctx.gate.profile.allow_active:
            for t in ctx.targets:
                result.not_tested.append(
                    NotTested(
                        check=self.name,
                        asset=t,
                        reason=f"Skipped under '{ctx.gate.profile.name}' (passive) profile.",
                    )
                )
            return result

        if shutil.which("nmap") is None:
            for t in ctx.targets:
                result.not_tested.append(
                    NotTested(
                        check=self.name,
                        asset=t,
                        reason="External binary 'nmap' not found in PATH.",
                    )
                )
            return result

        nmap_targets = sorted({_target_for_nmap(t) for t in ctx.targets})
        privileged = _is_root()
        if not privileged:
            if ctx.os_detect:
                result.not_tested.append(
                    NotTested(
                        check="nmap-discovery:os-detect",
                        asset=",".join(nmap_targets),
                        reason="OS detection (-O) requires root; run with 'sudo $(which artemis) scan ...'. Continuing with TCP connect + version scan.",
                    )
                )
            if ctx.scan_type == "syn":
                result.not_tested.append(
                    NotTested(
                        check="nmap-discovery:syn-scan",
                        asset=",".join(nmap_targets),
                        reason="SYN scan (-sS) requires root; fell back to TCP connect (-sT).",
                    )
                )
        cmd = build_nmap_command(ctx, nmap_targets, is_root=privileged)

        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                capture_output=True,
                text=True,
                timeout=300,
                shell=False,
                check=False,
            )
            if proc.returncode != 0 or not proc.stdout.strip():
                for t in nmap_targets:
                    result.not_tested.append(
                        NotTested(
                            check=self.name,
                            asset=t,
                            reason=f"Nmap exited with code {proc.returncode}: {proc.stderr.strip()[:200]}",
                        )
                    )
                return result

            parsed_assets, nse_findings = parse_nmap_xml_full(proc.stdout)
            result.assets.extend(parsed_assets)
            result.findings.extend(nse_findings)
            result.soc_entries.append(
                SOCObservabilityEntry(
                    phase="Discovery (Active)",
                    activity="TCP connect top-100 port & version scan (Nmap -sT -sV)",
                    profile=ctx.gate.profile.name,
                    expected_telemetry="Sequential TCP connect probes to top 100 ports + banner grabs",
                    recommended_sensor="Firewall / NIDS (Suricata/Zeek conn.log)",
                )
            )
        except Exception as exc:
            for t in nmap_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=t, reason=f"Nmap execution error: {exc}")
                )
        return result