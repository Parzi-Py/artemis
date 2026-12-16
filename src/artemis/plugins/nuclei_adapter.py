"""Nuclei YAML template runner (-jsonl) with targeted tags, CVSS extraction, and disk-backed output."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from artemis.models import (
    CVSSInfo,
    Confidence,
    Finding,
    FindingStatus,
    NotTested,
    SOCObservabilityEntry,
    Severity,
)
from artemis.plugins.base import PluginBase, PluginResult, ScanContext, collect_web_urls
from artemis.storage.redaction import redact_text


class NucleiAdapterPlugin(PluginBase):
    name = "nuclei"
    version = "0.2.0"
    description = "Targeted template-based vulnerability & CVE detection via Nuclei (-jsonl)."
    category = "analyzer"
    safety = "safe"
    requires_binaries = ["nuclei"]

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        http_targets = collect_web_urls(ctx)
        if not http_targets:
            return result

        if not ctx.gate.profile.allow_active:
            for t in http_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=t, reason=f"Skipped under '{ctx.gate.profile.name}' profile.")
                )
            return result

        nuclei_bin = shutil.which("nuclei")
        if nuclei_bin is None:
            for t in http_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=t, reason="External binary 'nuclei' not found in PATH.")
                )
            return result

        # Floor rate-limit at >=25 req/s for template scanning unless passive, so targeted templates finish in time
        rl = max(25, int(ctx.gate.profile.requests_per_second * 5))
        conc = max(10, ctx.gate.profile.concurrency)

        with tempfile.TemporaryDirectory() as tmpdir:
            out_jsonl = Path(tmpdir) / "nuclei_out.jsonl"
            cmd = [
                nuclei_bin,
                "-jsonl",
                "-o",
                str(out_jsonl),
                "-silent",
                "-nc",
                "-timeout",
                "5",
                "-retries",
                "1",
                "-mhe",
                "15",
                "-rl",
                str(rl),
                "-c",
                str(conc),
                "-tags",
                "cve,misconfig,exposure,panel,default-login,tech",
            ]
            if not ctx.allow_intrusive:
                cmd.extend(["-etags", "intrusive,dos,fuzz"])
            custom_tpl_dir = ctx.config_dir / "nuclei-templates"
            if custom_tpl_dir.is_dir():
                cmd.extend(["-t", str(custom_tpl_dir)])
            for u in http_targets:
                cmd.extend(["-u", u])

            timed_out = False
            try:
                proc = await asyncio.to_thread(
                    subprocess.run, cmd, capture_output=True, text=True, timeout=300, shell=False, check=False
                )
                if proc.returncode != 0 and not out_jsonl.is_file():
                    err = (proc.stderr or "").strip()[:200] or "run 'nuclei -ut' to install/update templates"
                    for u in http_targets:
                        result.not_tested.append(
                            NotTested(check=self.name, asset=u, reason=f"Nuclei exited {proc.returncode}: {err}")
                        )
                    return result
            except subprocess.TimeoutExpired:
                timed_out = True
                for u in http_targets:
                    result.not_tested.append(
                        NotTested(
                            check=self.name,
                            asset=u,
                            reason="Nuclei reached 300s timeout; all findings written prior to timeout were preserved.",
                        )
                    )
            except Exception as exc:
                for u in http_targets:
                    result.not_tested.append(
                        NotTested(check=self.name, asset=u, reason=f"Nuclei execution error: {exc}")
                    )
                return result

            jsonl_text = out_jsonl.read_text(encoding="utf-8", errors="replace") if out_jsonl.is_file() else ""

        counter = 1
        for line in jsonl_text.splitlines():
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = item.get("info", {})
            sev_str = str(info.get("severity", "info")).lower()
            sev = Severity(sev_str) if sev_str in {s.value for s in Severity} else Severity.INFO
            matched = str(item.get("matched-at", item.get("host", "")))
            asset_name = urlparse(matched).hostname or matched
            classification = info.get("classification", {}) or {}
            cves = classification.get("cve-id") or []
            cwes = classification.get("cwe-id") or []
            cvss_score_raw = classification.get("cvss-score")
            cvss_vec = str(classification.get("cvss-metrics") or "")
            cvss_obj = None
            if cvss_score_raw is not None:
                try:
                    cvss_obj = CVSSInfo(version="3.1", score=float(cvss_score_raw), vector=cvss_vec)
                except (TypeError, ValueError):
                    cvss_obj = None
            refs = [r for r in (info.get("reference") or []) if str(r).startswith("https://")]

            result.findings.append(
                Finding(
                    id=f"NUC-{counter:03d}",
                    title=str(info.get("name", item.get("template-id", "Nuclei Finding"))),
                    severity=sev,
                    status=FindingStatus.CONFIRMED,
                    confidence=Confidence.HIGH,
                    source_plugin=self.name,
                    evidence_type="Nuclei Template Match",
                    asset=asset_name,
                    location=matched,
                    cvss=cvss_obj,
                    cve=cves if isinstance(cves, list) else [cves],
                    cwe=cwes if isinstance(cwes, list) else [cwes],
                    description=str(info.get("description", "Matched Nuclei template.")),
                    evidence=redact_text(str(item.get("matcher-name") or item.get("extracted-results") or matched)),
                    remediation=str(info.get("remediation", "Review template advisory and apply vendor fix.")),
                    references=refs,
                )
            )
            counter += 1

        if not timed_out or counter > 1:
            result.soc_entries.append(
                SOCObservabilityEntry(
                    phase="Analysis (Nuclei)",
                    activity="Targeted template vulnerability & CVE checks",
                    profile=ctx.gate.profile.name,
                    expected_telemetry="Structured HTTP template requests against discovered web services",
                    recommended_sensor="WAF / NIDS / Web Access Logs",
                )
            )
        return result
