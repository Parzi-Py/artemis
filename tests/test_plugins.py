"""Tests for PluginManager, drop-in plugins, and Nmap XML parsing."""

from __future__ import annotations

from pathlib import Path

from artemis.plugin_manager import PluginManager
from artemis.plugins.nmap_adapter import parse_nmap_xml


def test_builtin_plugins_discovered(tmp_path: Path) -> None:
    pm = PluginManager(config_dir=tmp_path)
    names = {r.plugin.name for r in pm.discover()}
    assert {"passive-ct", "nmap-discovery", "http-rules"}.issubset(names)


def test_dropin_plugin_discovery_and_safety_gate(tmp_path: Path) -> None:
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir(parents=True)
    (plugins_dir / "custom_intrusive.py").write_text(
        """
from artemis.plugins.base import PluginBase, PluginResult, ScanContext

class CustomIntrusivePlugin(PluginBase):
    name = "custom-intrusive"
    category = "analyzer"
    safety = "intrusive"

    async def run(self, ctx: ScanContext) -> PluginResult:
        return PluginResult()
""",
        encoding="utf-8",
    )

    pm = PluginManager(config_dir=tmp_path)
    issues = pm.validate_config_assets()
    assert issues == []

    selected_safe, skipped = pm.select(allow_intrusive=False)
    assert all(r.plugin.name != "custom-intrusive" for r in selected_safe)
    assert any(name == "custom-intrusive" for name, _ in skipped)

    selected_all, _ = pm.select(allow_intrusive=True)
    assert any(r.plugin.name == "custom-intrusive" for r in selected_all)


def test_parse_nmap_xml() -> None:
    sample_xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="192.168.56.10" addrtype="ipv4"/>
    <hostnames><hostname name="lab.local"/></hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0">
          <cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe>
        </service>
      </port>
    </ports>
  </host>
</nmaprun>"""
    assets = parse_nmap_xml(sample_xml)
    assert len(assets) == 1
    assert assets[0].name == "lab.local"
    assert "80/tcp http (nginx 1.18.0)" in assets[0].services
    assert "cpe:/a:igor_sysoev:nginx:1.18.0" in assets[0].cpe
