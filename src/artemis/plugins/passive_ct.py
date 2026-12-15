"""Passive Certificate Transparency (crt.sh) & DNS discovery plugin."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

import dns.resolver

from artemis.models import Asset, NotTested, SOCObservabilityEntry
from artemis.plugins.base import PluginBase, PluginResult, ScanContext


def _extract_domain(target: str) -> str | None:
    raw = target.strip()
    if "://" in raw:
        raw = urlparse(raw).hostname or ""
    if "/" in raw:
        return None
    try:
        ipaddress.ip_address(raw)
        return None
    except ValueError:
        return raw.lower().rstrip(".") if "." in raw else None


class PassiveCTPlugin(PluginBase):
    name = "passive-ct"
    version = "0.1.0"
    description = "Passive subdomain & DNS discovery via Certificate Transparency (crt.sh) and DNS."
    category = "discovery"
    safety = "safe"
    requires_binaries = []

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        domains = sorted({d for t in ctx.targets if (d := _extract_domain(t)) is not None})
        if not domains:
            return result

        for domain in domains:
            subdomains: set[str] = {domain}
            try:
                resp = await ctx.gate.http_get(
                    f"https://crt.sh/?q=%25.{domain}&output=json",
                    allow_external_osint=True,
                )
                if resp.status_code == 200:
                    for entry in resp.json():
                        for name in str(entry.get("name_value", "")).splitlines():
                            cleaned = name.strip().lstrip("*.").lower()
                            if (cleaned == domain or cleaned.endswith(f".{domain}")) and " " not in cleaned:
                                subdomains.add(cleaned)
                else:
                    result.not_tested.append(
                        NotTested(
                            check="passive-ct:crt.sh",
                            asset=domain,
                            reason=f"crt.sh returned HTTP {resp.status_code}",
                        )
                    )
            except Exception as exc:
                result.not_tested.append(
                    NotTested(
                        check="passive-ct:crt.sh",
                        asset=domain,
                        reason=f"crt.sh query failed: {exc}",
                    )
                )

            for sub in sorted(subdomains)[:50]:
                ips: list[str] = []
                try:
                    answers = dns.resolver.resolve(sub, "A", lifetime=4.0)
                    ips = [r.to_text() for r in answers]
                except Exception:
                    continue
                if ips:
                    result.assets.append(
                        Asset(
                            id=f"asset-{sub}",
                            name=sub,
                            address=ips[0],
                            os="Unknown",
                            services=[],
                        )
                    )

        result.soc_entries.append(
            SOCObservabilityEntry(
                phase="Discovery (Passive)",
                activity="Certificate Transparency & passive DNS lookup",
                profile=ctx.gate.profile.name,
                expected_telemetry="External OSINT queries only; zero direct packets to target",
                recommended_sensor="External DNS / Threat Intel monitoring",
            )
        )
        return result
