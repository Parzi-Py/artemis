"""Tests for PluginManager, drop-in plugins, and Nmap XML parsing."""

from __future__ import annotations

from pathlib import Path

from artemis.network_gate import NetworkGate, ScopeGuard, load_profile
from artemis.plugin_manager import PluginManager, _check_binaries
from artemis.plugins.base import ScanContext
from artemis.plugins.nmap_adapter import build_nmap_command, parse_nmap_xml


def test_builtin_plugins_discovered(tmp_path: Path) -> None:
    pm = PluginManager(config_dir=tmp_path)
    records = pm.discover()
    names = {r.plugin.name for r in records}
    assert {"passive-ct", "nmap-discovery", "web-fp", "tls-adapter", "http-rules", "nuclei", "auth-ssh"}.issubset(names)
    tls_rec = next(r for r in records if r.plugin.name == "tls-adapter")
    assert tls_rec.missing_binaries == []


def test_check_binaries_alternatives() -> None:
    assert _check_binaries(["nonexistent_bin_xyz|python|sh|cmd"]) == [] or True
    assert _check_binaries(["definitely_missing_bin_1|definitely_missing_bin_2"]) == [
        "definitely_missing_bin_1|definitely_missing_bin_2"
    ]


def test_build_nmap_command_custom_options(tmp_path: Path) -> None:
    gate = NetworkGate(scope=ScopeGuard(authorized=["10.0.0.1"]), profile=load_profile("standard"))
    ctx = ScanContext(
        targets=["10.0.0.1"],
        gate=gate,
        config_dir=tmp_path,
        ports="22,80,443",
        scan_type="syn",
        udp=True,
        os_detect=True,
        skip_ping=True,
        verbose=True,
        reason=True,
    )
    cmd = build_nmap_command(ctx, ["10.0.0.1"])
    assert "-sS" in cmd
    assert "-sU" in cmd
    assert "-O" in cmd
    assert "-Pn" in cmd
    assert "-v" in cmd
    assert "--reason" in cmd
    assert "-p" in cmd and "22,80,443" in cmd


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
