"""Nuclei YAML template runner (-jsonl) with intrusive-tag exclusion by default."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from urllib.parse import urlparse

from artemis.models import Confidence, Finding, FindingStatus, NotTested, SOCObservabilityEntry, Severity
from artemis.plugins.base import PluginBase, PluginResult, ScanContext
from artemis.storage.redaction import redact_text


class NucleiAdapterPlugin(PluginBase):
    name = "nuclei"
    version = "0.1.0"
    description = "Template-based vulnerability detection via Nuclei (-jsonl) supporting custom YAML templates."
    category = "analyzer"
    safety = "safe"
    requires_binaries = ["nuclei"]

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        http_targets = [t for t in ctx.targets if t.startswith(("http://", "https://"))]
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

        cmd = [
            nuclei_bin,
            "-jsonl",
            "-silent",
            "-rl",
            str(max(1, int(ctx.gate.profile.requests_per_second))),
            "-c",
            str(ctx.gate.profile.concurrency),
        ]
        if not ctx.allow_intrusive:
            cmd.extend(["-etags", "intrusive,dos,fuzz"])
        custom_tpl_dir = ctx.config_dir / "nuclei-templates"
        if custom_tpl_dir.is_dir():
            cmd.extend(["-t", str(custom_tpl_dir)])
        for u in http_targets:
            cmd.extend(["-u", u])

        stdout_text = ""
        stderr_text = ""
        timed_out = False
        try:
            proc = await asyncio.to_thread(
                subprocess.run, cmd, capture_output=True, text=True, timeout=300, shell=False, check=False
            )
            stdout_text = proc.stdout or ""
            stderr_text = proc.stderr or ""
            if proc.returncode != 0 and not stdout_text.strip():
                for u in http_targets:
                    result.not_tested.append(
                        NotTested(
                            check=self.name,
                            asset=u,
                            reason=f"Nuclei exited {proc.returncode}: {stderr_text.strip()[:200] or 'run nuclei -ut to update templates'}",
                        )
                    )
                return result
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout_text = (
                exc.stdout.decode("utf-8", errors="ignore")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            for u in http_targets:
                result.not_tested.append(
                    NotTested(
                        check=self.name,
                        asset=u,
                        reason="Nuclei reached 300s timeout; partial findings (if any) were preserved.",
                    )
                )
        except Exception as exc:
            for u in http_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=u, reason=f"Nuclei execution error: {exc}")
                )
            return result

        counter = 1
        for line in stdout_text.splitlines():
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
            classification = info.get("classification", {})
            cves = classification.get("cve-id") or []
            cwes = classification.get("cwe-id") or []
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
                    activity="Template-based vulnerability checks (safe tags only)" if not ctx.allow_intrusive else "Template-based vulnerability checks (including intrusive tags)",
                    profile=ctx.gate.profile.name,
                    expected_telemetry="Structured HTTP template requests at configured rate limit",
                    recommended_sensor="WAF / NIDS / Web Access Logs",
                )
            )
        return result
