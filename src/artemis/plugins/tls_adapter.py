"""TLS/SSL assessment adapter wrapping testssl.sh or sslyze (no shell=True)."""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import ssl
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from artemis.models import Confidence, Finding, FindingStatus, NotTested, SOCObservabilityEntry, Severity
from artemis.plugins.base import PluginBase, PluginResult, ScanContext, collect_web_urls


def _extract_tls_targets(targets: list[str]) -> list[str]:
    out: list[str] = []
    for t in targets:
        if t.startswith("https://"):
            parsed = urlparse(t)
            if parsed.hostname:
                port = parsed.port or 443
                out.append(f"{parsed.hostname}:{port}")
    return sorted(set(out))


def _python_ssl_check(host: str, port: int, timeout: float) -> list[Finding]:
    """Built-in Python ssl fallback when testssl/testssl.sh is not installed."""
    findings: list[Finding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version() or "Unknown"
                if cert and "notAfter" in cert:
                    exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp - datetime.now(timezone.utc)).days
                    if days_left < 0:
                        findings.append(
                            Finding(
                                id="TLS-PY-EXP",
                                title="Expired TLS Certificate",
                                severity=Severity.HIGH,
                                status=FindingStatus.CONFIRMED,
                                confidence=Confidence.HIGH,
                                source_plugin="tls-adapter",
                                evidence_type="Built-in Python TLS Inspection",
                                asset=host,
                                location=f"{host}:{port}",
                                cwe=["CWE-298"],
                                description=f"The TLS certificate expired {abs(days_left)} day(s) ago.",
                                evidence=f"notAfter: {cert['notAfter']} | protocol: {proto}",
                                remediation="Renew and deploy a valid TLS certificate.",
                            )
                        )
                    elif days_left <= 30:
                        findings.append(
                            Finding(
                                id="TLS-PY-SOON",
                                title="TLS Certificate Expiring Soon",
                                severity=Severity.LOW,
                                status=FindingStatus.CONFIRMED,
                                confidence=Confidence.HIGH,
                                source_plugin="tls-adapter",
                                evidence_type="Built-in Python TLS Inspection",
                                asset=host,
                                location=f"{host}:{port}",
                                description=f"The TLS certificate expires in {days_left} day(s).",
                                evidence=f"notAfter: {cert['notAfter']} | protocol: {proto}",
                                remediation="Schedule TLS certificate renewal before expiration.",
                            )
                        )
                if proto in {"TLSv1", "TLSv1.1", "SSLv3"}:
                    findings.append(
                        Finding(
                            id="TLS-PY-LEGACY",
                            title=f"Legacy TLS Protocol Negotiated ({proto})",
                            severity=Severity.MEDIUM,
                            status=FindingStatus.CONFIRMED,
                            confidence=Confidence.HIGH,
                            source_plugin="tls-adapter",
                            evidence_type="Built-in Python TLS Inspection",
                            asset=host,
                            location=f"{host}:{port}",
                            cwe=["CWE-326"],
                            description=f"Server negotiated deprecated protocol {proto}.",
                            evidence=f"Negotiated protocol: {proto}",
                            remediation="Disable TLSv1.0/TLSv1.1 and enforce TLSv1.2 or TLSv1.3.",
                        )
                    )
    except ssl.SSLError as exc:
        findings.append(
            Finding(
                id="TLS-PY-ERR",
                title="TLS Certificate Validation Issue",
                severity=Severity.MEDIUM,
                status=FindingStatus.VERIFY,
                confidence=Confidence.MEDIUM,
                source_plugin="tls-adapter",
                evidence_type="Built-in Python TLS Inspection",
                asset=host,
                location=f"{host}:{port}",
                cwe=["CWE-295"],
                description=f"TLS handshake/certificate validation failed: {exc}",
                evidence=str(exc),
                remediation="Verify certificate chain, hostname SANs, and trust store configuration.",
            )
        )
    return findings


class TlsAdapterPlugin(PluginBase):
    name = "tls-adapter"
    version = "0.2.0"
    description = "TLS cipher, protocol, and certificate analysis via testssl/testssl.sh (with built-in Python SSL fallback)."
    category = "analyzer"
    safety = "safe"
    requires_binaries = []

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        tls_targets = _extract_tls_targets(collect_web_urls(ctx, https_only=True))
        if not tls_targets:
            return result

        if not ctx.gate.profile.allow_active:
            for t in tls_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=t, reason=f"Skipped under '{ctx.gate.profile.name}' profile.")
                )
            return result

        binary = shutil.which("testssl.sh") or shutil.which("testssl")
        if binary is None:
            for host_port in tls_targets:
                await ctx.gate.limiter.acquire()
                host, port_str = host_port.rsplit(":", 1)
                try:
                    py_findings = await asyncio.to_thread(
                        _python_ssl_check, host, int(port_str), ctx.gate.profile.timeout_sec
                    )
                    result.findings.extend(py_findings)
                except Exception as exc:
                    result.not_tested.append(
                        NotTested(check=self.name, asset=host_port, reason=f"Python SSL check error: {exc}")
                    )
            result.soc_entries.append(
                SOCObservabilityEntry(
                    phase="Analysis (TLS)",
                    activity="Built-in Python TLS certificate & protocol check",
                    profile=ctx.gate.profile.name,
                    expected_telemetry="Single TLS handshake per HTTPS target",
                    recommended_sensor="NIDS / Zeek ssl.log",
                )
            )
            return result

        counter = 1
        for host_port in tls_targets:
            await ctx.gate.limiter.acquire()
            with tempfile.TemporaryDirectory() as tmpdir:
                json_out = Path(tmpdir) / "testssl.json"
                cmd = [binary, "--quiet", "--jsonfile", str(json_out), host_port]
                try:
                    proc = await asyncio.to_thread(
                        subprocess.run, cmd, capture_output=True, text=True, timeout=180, shell=False, check=False
                    )
                    if not json_out.is_file():
                        result.not_tested.append(
                            NotTested(check=self.name, asset=host_port, reason=f"testssl exited {proc.returncode}")
                        )
                        continue
                    data = json.loads(json_out.read_text(encoding="utf-8"))
                    for item in data if isinstance(data, list) else []:
                        sev_raw = str(item.get("severity", "OK")).upper()
                        if sev_raw not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                            continue
                        sev = Severity(sev_raw.lower())
                        result.findings.append(
                            Finding(
                                id=f"TLS-{counter:03d}",
                                title=f"TLS Issue: {item.get('id', 'unknown')}",
                                severity=sev,
                                status=FindingStatus.CONFIRMED,
                                confidence=Confidence.HIGH,
                                source_plugin=self.name,
                                evidence_type="TLS Handshake Inspection (testssl.sh)",
                                asset=host_port.split(":")[0],
                                location=host_port,
                                cve=[item["cve"]] if item.get("cve") else [],
                                cwe=[item["cwe"]] if item.get("cwe") else [],
                                description=str(item.get("finding", "TLS weakness detected.")),
                                evidence=json.dumps(item, indent=2),
                                remediation="Disable legacy TLS protocols/ciphers and enforce modern TLS 1.2+/1.3.",
                            )
                        )
                        counter += 1
                except Exception as exc:
                    result.not_tested.append(
                        NotTested(check=self.name, asset=host_port, reason=f"testssl error: {exc}")
                    )

        result.soc_entries.append(
            SOCObservabilityEntry(
                phase="Analysis (TLS)",
                activity="TLS protocol & cipher suite enumeration (testssl.sh)",
                profile=ctx.gate.profile.name,
                expected_telemetry="Multiple TLS ClientHello handshakes with varied cipher suites",
                recommended_sensor="NIDS / Zeek ssl.log",
            )
        )
        return result
