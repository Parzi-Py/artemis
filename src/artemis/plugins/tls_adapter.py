"""TLS/SSL assessment adapter wrapping testssl.sh or sslyze (no shell=True)."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from artemis.models import Confidence, Finding, FindingStatus, NotTested, SOCObservabilityEntry, Severity
from artemis.plugins.base import PluginBase, PluginResult, ScanContext


def _extract_tls_targets(targets: list[str]) -> list[str]:
    out: list[str] = []
    for t in targets:
        if t.startswith("https://"):
            parsed = urlparse(t)
            if parsed.hostname:
                port = parsed.port or 443
                out.append(f"{parsed.hostname}:{port}")
    return sorted(set(out))


class TlsAdapterPlugin(PluginBase):
    name = "tls-adapter"
    version = "0.1.0"
    description = "TLS cipher, protocol, and certificate analysis via testssl.sh or sslyze."
    category = "analyzer"
    safety = "safe"
    requires_binaries = ["testssl.sh"]

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        tls_targets = _extract_tls_targets(ctx.targets)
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
            for t in tls_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=t, reason="External binary 'testssl.sh' not found in PATH.")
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
