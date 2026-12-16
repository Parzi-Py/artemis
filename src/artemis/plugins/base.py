"""Base contract for all Artemis plugins (built-in, entry-point, and drop-in)."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from artemis.models import Asset, Finding, NotTested, SOCObservabilityEntry
from artemis.network_gate import NetworkGate

_PORT_PROTO_RE = re.compile(r"^(\d+)/tcp\s+(\S+)")


def collect_web_urls(ctx: "ScanContext", *, https_only: bool = False) -> list[str]:
    """Return explicit http(s):// targets plus web URLs derived from Nmap-discovered assets."""
    urls: list[str] = []
    for t in ctx.targets:
        if https_only and t.startswith("https://"):
            urls.append(t)
        elif not https_only and t.startswith(("http://", "https://")):
            urls.append(t)

    for asset in ctx.discovered_assets:
        host = asset.name or asset.address
        for svc in asset.services:
            m = _PORT_PROTO_RE.match(svc.strip())
            if not m:
                continue
            port = int(m.group(1))
            svc_name = m.group(2).lower()
            is_https = "https" in svc_name or "ssl/http" in svc_name or port in {443, 8443}
            is_http = "http" in svc_name or port in {80, 8000, 8080, 8081, 3000}
            if is_https:
                url = f"https://{host}" if port == 443 else f"https://{host}:{port}"
                urls.append(url)
            elif not https_only and is_http:
                url = f"http://{host}" if port == 80 else f"http://{host}:{port}"
                urls.append(url)

    return list(dict.fromkeys(urls))


@dataclass
class ScanContext:
    """Shared execution context passed to every plugin."""

    targets: list[str]
    gate: NetworkGate
    config_dir: Path
    excluded: list[str] = field(default_factory=list)
    allow_intrusive: bool = False

    # --- Nmap / discovery options ---
    nmap_scripts: str | None = None
    ports: str | None = None
    top_ports: int = 100
    scan_type: Literal["connect", "syn"] = "connect"
    udp: bool = False
    os_detect: bool = False
    skip_ping: bool = False
    verbose: bool = False
    reason: bool = False
    auth_ssh: str | None = None

    # --- Cross-plugin state ---
    discovered_assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    db_path: Path | None = None

    # --- Optional AI defensive triage (local env vars) ---
    ai_provider: str | None = None
    ai_model: str | None = None
    ai_prompt: str | None = None


@dataclass
class PluginResult:
    """Normalized output emitted by a plugin."""

    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    not_tested: list[NotTested] = field(default_factory=list)
    soc_entries: list[SOCObservabilityEntry] = field(default_factory=list)


class PluginBase(ABC):
    """Abstract base class required for all Artemis plugins."""

    name: str = "unnamed-plugin"
    version: str = "0.1.0"
    description: str = ""
    category: Literal["discovery", "analyzer", "importer", "exporter"] = "analyzer"
    safety: Literal["safe", "intrusive"] = "safe"
    requires_binaries: list[str] = []

    @abstractmethod
    async def run(self, ctx: ScanContext) -> PluginResult:
        """Execute the plugin against targets in ScanContext."""