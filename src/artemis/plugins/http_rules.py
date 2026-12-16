"""Declarative YAML HTTP security header & configuration analyzer."""

from __future__ import annotations

import re
from importlib import resources
from pathlib import Path
from urllib.parse import urlparse

import yaml

from artemis.models import (
    Asset,
    Confidence,
    Finding,
    FindingStatus,
    NotTested,
    SOCObservabilityEntry,
    Severity,
)
from artemis.plugins.base import PluginBase, PluginResult, ScanContext, collect_web_urls


def _load_http_rules(config_dir: Path) -> list[dict]:
    rules: list[dict] = []
    pkg_file = resources.files("artemis.rules").joinpath("http_config.yaml")
    if pkg_file.is_file():
        data = yaml.safe_load(pkg_file.read_text(encoding="utf-8")) or {}
        rules.extend(data.get("rules", []))

    user_rules_dir = config_dir / "rules"
    if user_rules_dir.is_dir():
        for yml in sorted(user_rules_dir.glob("*.yaml")):
            data = yaml.safe_load(yml.read_text(encoding="utf-8")) or {}
            rules.extend(data.get("rules", []))
    return rules


def _redact_headers(headers: dict[str, str]) -> str:
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key"}
    lines: list[str] = []
    for k, v in headers.items():
        val = "[REDACTED]" if k.lower() in sensitive else v
        lines.append(f"{k}: {val}")
    return "\n".join(lines[:30])


class HttpRulesPlugin(PluginBase):
    name = "http-rules"
    version = "0.1.0"
    description = "Evaluates HTTP security headers and banner leaks using declarative YAML rules."
    category = "analyzer"
    safety = "safe"
    requires_binaries = []

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        http_targets = collect_web_urls(ctx)
        if not http_targets:
            return result

        if not ctx.gate.profile.allow_active:
            for t in http_targets:
                result.not_tested.append(
                    NotTested(
                        check=self.name,
                        asset=t,
                        reason=f"Skipped under '{ctx.gate.profile.name}' (passive) profile.",
                    )
                )
            return result

        rules = _load_http_rules(ctx.config_dir)
        counter = 1

        for url in http_targets:
            parsed = urlparse(url)
            asset_name = parsed.hostname or url
            try:
                resp = await ctx.gate.http_get(url)
            except Exception as exc:
                result.not_tested.append(
                    NotTested(check=self.name, asset=asset_name, reason=f"HTTP request failed: {exc}")
                )
                continue

            lower_headers = {k.lower(): v for k, v in resp.headers.items()}
            server_hdr = lower_headers.get("server", "").strip()
            if server_hdr and re.search(r"/\d+\.\d+", server_hdr):
                result.assets.append(
                    Asset(
                        id=f"asset-{asset_name}",
                        name=asset_name,
                        address=asset_name,
                        technologies=[server_hdr],
                    )
                )
            evidence_block = f"GET {resp.url} -> HTTP {resp.status_code}\n{_redact_headers(dict(resp.headers))}"

            for rule in rules:
                req_scheme = rule.get("scheme", "any")
                if req_scheme != "any" and parsed.scheme != req_scheme:
                    continue

                check_type = rule.get("check_type")
                hdr = str(rule.get("header", "")).lower()
                triggered = False

                if check_type == "missing_header":
                    val = lower_headers.get(hdr)
                    expected = rule.get("expected_value")
                    if hdr == "x-frame-options" and "frame-ancestors" in lower_headers.get("content-security-policy", "").lower():
                        triggered = False
                    elif val is None or (expected and expected.lower() not in val.lower()):
                        triggered = True
                elif check_type == "header_has_version":
                    val = lower_headers.get(hdr, "")
                    if val and re.search(r"/\d+\.\d+", val):
                        triggered = True

                if triggered:
                    sev = Severity(rule.get("severity", "info"))
                    result.findings.append(
                        Finding(
                            id=f"ART-{counter:03d}",
                            title=rule["title"],
                            severity=sev,
                            status=FindingStatus.CONFIRMED,
                            confidence=Confidence.HIGH,
                            source_plugin=self.name,
                            evidence_type="HTTP Response Header Inspection",
                            asset=asset_name,
                            location=str(resp.url),
                            cwe=rule.get("cwe", []),
                            description=rule.get("description", "").strip(),
                            evidence=evidence_block,
                            remediation=rule.get("remediation", "").strip(),
                            references=[r for r in rule.get("references", []) if r.startswith("https://")],
                        )
                    )
                    counter += 1

        result.soc_entries.append(
            SOCObservabilityEntry(
                phase="Analysis (HTTP Config)",
                activity="HTTP security header inspection via YAML rules",
                profile=ctx.gate.profile.name,
                expected_telemetry="Single HTTP GET request per target URL",
                recommended_sensor="Web Server Access Logs / WAF",
            )
        )
        return result
