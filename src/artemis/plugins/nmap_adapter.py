"""Safe Nmap XML (-oX) wrapper plugin for port, service, and CPE discovery.

Modified to honor stealth profile parameters (timing, decoys, source port,
randomize hosts, max rate, max retries). Protocol manipulation flags
(-f, --mtu, --ttl, --spoof-mac, --badsum) are intentionally NOT supported.
"""

from __future__ import annotations

import asyncio
import shutil
import subprocess
import xml.etree.ElementTree as ET
from urllib.parse import urlparse

from artemis.models import Asset, NotTested, SOCObservabilityEntry
from artemis.plugins.base import PluginBase, PluginResult, ScanContext


def _target_for_nmap(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target


def parse_nmap_xml(xml_text: str) -> list[Asset]:
    """Parse Nmap -oX XML output into normalized Asset objects."""
    assets: list[Asset] = []
    root = ET.fromstring(xml_text)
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
    return assets


def build_nmap_command(ctx: ScanContext, targets: list[str]) -> list[str]:
    """Build a safe Nmap argument list from ScanContext (no shell=True)."""
    scan_flag = "-sS" if ctx.scan_type == "syn" else "-sT"
    cmd = ["nmap", scan_flag, "-sV"]
    if ctx.udp:
        cmd.append("-sU")
    if ctx.os_detect:
        cmd.append("-O")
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

    # --- Stealth profile parameters ---
    profile = ctx.gate.profile
    if getattr(profile, "nmap_timing", None):
        cmd.append(profile.nmap_timing)
    if getattr(profile, "nmap_decoys", None):
        cmd.extend(["-D", profile.nmap_decoys])
    if getattr(profile, "nmap_source_port", None):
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
        cmd = build_nmap_command(ctx, nmap_targets)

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

            result.assets.extend(parse_nmap_xml(proc.stdout))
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