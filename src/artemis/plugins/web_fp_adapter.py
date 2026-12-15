"""Web technology & WAF fingerprinting adapter wrapping whatweb and wafw00f."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from artemis.models import Asset, NotTested, SOCObservabilityEntry
from artemis.plugins.base import PluginBase, PluginResult, ScanContext, collect_web_urls


class WebFingerprintPlugin(PluginBase):
    name = "web-fp"
    version = "0.2.0"
    description = "Web technology and WAF detection via whatweb and wafw00f."
    category = "discovery"
    safety = "safe"
    requires_binaries = ["whatweb|wafw00f"]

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

        whatweb_bin = shutil.which("whatweb")
        wafw00f_bin = shutil.which("wafw00f")
        if whatweb_bin is None and wafw00f_bin is None:
            for t in http_targets:
                result.not_tested.append(
                    NotTested(check=self.name, asset=t, reason="Neither 'whatweb' nor 'wafw00f' found in PATH.")
                )
            return result

        for url in http_targets:
            host = urlparse(url).hostname or url
            techs: list[str] = []
            waf_name: str | None = None

            if whatweb_bin:
                await ctx.gate.limiter.acquire()
                with tempfile.TemporaryDirectory() as tmpdir:
                    out_json = Path(tmpdir) / "whatweb.json"
                    cmd = [whatweb_bin, "--log-json", str(out_json), "-q", url]
                    try:
                        proc = await asyncio.to_thread(
                            subprocess.run, cmd, capture_output=True, text=True, timeout=60, shell=False, check=False
                        )
                        if out_json.is_file() and proc.returncode == 0:
                            entries = json.loads(out_json.read_text(encoding="utf-8"))
                            for entry in entries if isinstance(entries, list) else []:
                                techs.extend(entry.get("plugins", {}).keys())
                    except Exception as exc:
                        result.not_tested.append(
                            NotTested(check="web-fp:whatweb", asset=host, reason=f"whatweb error: {exc}")
                        )

            if wafw00f_bin:
                await ctx.gate.limiter.acquire()
                cmd = [wafw00f_bin, "-o", "-", "-f", "json", url]
                try:
                    proc = await asyncio.to_thread(
                        subprocess.run, cmd, capture_output=True, text=True, timeout=60, shell=False, check=False
                    )
                    if proc.returncode == 0 and proc.stdout.strip():
                        waf_data = json.loads(proc.stdout)
                        if isinstance(waf_data, list) and waf_data:
                            detected = waf_data[0].get("firewall")
                            if detected and str(detected).lower() != "none":
                                waf_name = str(detected)
                except Exception as exc:
                    result.not_tested.append(
                        NotTested(check="web-fp:wafw00f", asset=host, reason=f"wafw00f error: {exc}")
                    )

            result.assets.append(
                Asset(
                    id=f"asset-{host}",
                    name=host,
                    address=host,
                    technologies=sorted(set(techs)),
                    waf_detected=waf_name,
                )
            )

        result.soc_entries.append(
            SOCObservabilityEntry(
                phase="Discovery (Web Fingerprinting)",
                activity="Technology & WAF detection (whatweb / wafw00f)",
                profile=ctx.gate.profile.name,
                expected_telemetry="Targeted HTTP probes triggering WAF/app fingerprint signatures",
                recommended_sensor="WAF Logs / Web Server Access Logs",
            )
        )
        return result
