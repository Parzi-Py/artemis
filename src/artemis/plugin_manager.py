"""Plugin discovery and validation across built-ins, entry_points, and drop-in files."""

from __future__ import annotations

import importlib.metadata
import importlib.util
import inspect
import shutil
from dataclasses import dataclass
from pathlib import Path

import yaml

from artemis.plugins.auth_ssh_adapter import AuthSshPlugin
from artemis.plugins.base import PluginBase
from artemis.plugins.exploit_adapter import AdvisoryCorrelatorPlugin
from artemis.plugins.http_rules import HttpRulesPlugin
from artemis.plugins.nmap_adapter import NmapAdapterPlugin
from artemis.plugins.nuclei_adapter import NucleiAdapterPlugin
from artemis.plugins.passive_ct import PassiveCTPlugin
from artemis.plugins.tls_adapter import TlsAdapterPlugin
from artemis.plugins.web_fp_adapter import WebFingerprintPlugin

BUILTIN_PLUGINS: list[type[PluginBase]] = [
    PassiveCTPlugin,
    NmapAdapterPlugin,
    WebFingerprintPlugin,
    TlsAdapterPlugin,
    HttpRulesPlugin,
    NucleiAdapterPlugin,
    AuthSshPlugin,
    AdvisoryCorrelatorPlugin,
]


@dataclass
class PluginRecord:
    plugin: PluginBase
    origin: str  # "builtin" | "entrypoint" | "drop-in"
    missing_binaries: list[str]


def _check_binaries(requires: list[str]) -> list[str]:
    """Check required binaries; supports 'alt1|alt2' alternatives."""
    missing: list[str] = []
    for req in requires:
        alternatives = [alt.strip() for alt in req.split("|") if alt.strip()]
        if not any(shutil.which(alt) is not None for alt in alternatives):
            missing.append(req)
    return missing


def _load_dropin_file(path: Path) -> list[type[PluginBase]]:
    spec = importlib.util.spec_from_file_location(f"artemis_dropin_{path.stem}", path)
    if spec is None or spec.loader is None:
        return []
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    found: list[type[PluginBase]] = []
    for _, obj in inspect.getmembers(module, inspect.isclass):
        if issubclass(obj, PluginBase) and obj is not PluginBase and not inspect.isabstract(obj):
            found.append(obj)
    return found


class PluginManager:
    """Discovers, validates, and filters Artemis plugins."""

    def __init__(self, config_dir: Path) -> None:
        self.config_dir = config_dir
        self._records: dict[str, PluginRecord] = {}

    def discover(self) -> list[PluginRecord]:
        self._records.clear()

        # 1. Built-ins
        for cls in BUILTIN_PLUGINS:
            inst = cls()
            self._records[inst.name] = PluginRecord(
                plugin=inst,
                origin="builtin",
                missing_binaries=_check_binaries(inst.requires_binaries),
            )

        # 2. Installed Python entry_points
        try:
            eps = importlib.metadata.entry_points(group="artemis.plugins")
        except TypeError:
            eps = []
        for ep in eps:
            try:
                cls = ep.load()
                if inspect.isclass(cls) and issubclass(cls, PluginBase):
                    inst = cls()
                    if inst.name in self._records:
                        continue
                    self._records[inst.name] = PluginRecord(
                        plugin=inst,
                        origin="entrypoint",
                        missing_binaries=_check_binaries(inst.requires_binaries),
                    )
            except Exception:
                continue

        # 3. Local drop-in Python plugins (~/.config/artemis/plugins/*.py)
        dropin_dir = self.config_dir / "plugins"
        if dropin_dir.is_dir():
            for py_file in sorted(dropin_dir.glob("*.py")):
                if py_file.name.startswith("_"):
                    continue
                try:
                    loaded_classes = _load_dropin_file(py_file)
                except Exception:
                    continue
                for cls in loaded_classes:
                    inst = cls()
                    self._records[inst.name] = PluginRecord(
                        plugin=inst,
                        origin="drop-in",
                        missing_binaries=_check_binaries(inst.requires_binaries),
                    )

        return list(self._records.values())

    def get(self, name: str) -> PluginRecord | None:
        if not self._records:
            self.discover()
        return self._records.get(name)

    def select(
        self,
        *,
        names: list[str] | None = None,
        exclude_names: list[str] | None = None,
        allow_intrusive: bool = False,
    ) -> tuple[list[PluginRecord], list[tuple[str, str]]]:
        """Return selected runnable plugins and skipped (name, reason) pairs."""
        if not self._records:
            self.discover()

        selected: list[PluginRecord] = []
        skipped: list[tuple[str, str]] = []
        excluded_set = set(exclude_names or [])

        candidates = (
            [self._records[n] for n in names if n in self._records]
            if names
            else list(self._records.values())
        )
        if names:
            for n in names:
                if n not in self._records:
                    skipped.append((n, "Plugin not found"))

        for rec in candidates:
            if rec.plugin.name in excluded_set:
                skipped.append((rec.plugin.name, "Excluded via --exclude-plugins"))
                continue
            if rec.plugin.safety == "intrusive" and not allow_intrusive:
                skipped.append((rec.plugin.name, "Intrusive plugin skipped (--allow-intrusive not set)"))
                continue
            selected.append(rec)
        return selected, skipped

    def validate_config_assets(self) -> list[str]:
        """Validate custom YAML rules and drop-in directories; return list of issues."""
        issues: list[str] = []
        rules_dir = self.config_dir / "rules"
        if rules_dir.is_dir():
            for yml in sorted(rules_dir.glob("*.yaml")):
                try:
                    data = yaml.safe_load(yml.read_text(encoding="utf-8"))
                    if not isinstance(data, dict) or "rules" not in data:
                        issues.append(f"{yml}: missing top-level 'rules' key")
                except yaml.YAMLError as exc:
                    issues.append(f"{yml}: invalid YAML ({exc})")

        dropin_dir = self.config_dir / "plugins"
        if dropin_dir.is_dir():
            for py_file in sorted(dropin_dir.glob("*.py")):
                if py_file.name.startswith("_"):
                    continue
                try:
                    loaded = _load_dropin_file(py_file)
                    if not loaded:
                        issues.append(f"{py_file}: no PluginBase subclass found")
                except Exception as exc:
                    issues.append(f"{py_file}: failed to load ({exc})")
        return issues
