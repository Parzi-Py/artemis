"""Base contract for all Artemis plugins (built-in, entry-point, and drop-in)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from artemis.models import Asset, Finding, NotTested, SOCObservabilityEntry
from artemis.network_gate import NetworkGate


@dataclass
class ScanContext:
    """Shared execution context passed to every plugin."""

    targets: list[str]
    gate: NetworkGate
    config_dir: Path
    allow_intrusive: bool = False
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
    discovered_assets: list[Asset] = field(default_factory=list)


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
