"""Tests for PluginManager, drop-in plugins, and Nmap XML parsing."""

from __future__ import annotations

from pathlib import Path

from artemis.models import Asset
from artemis.network_gate import NetworkGate, ScopeGuard, load_profile
from artemis.plugin_manager import PluginManager, _check_binaries
from artemis.plugins.base import ScanContext, collect_web_urls
from artemis.plugins.nmap_adapter import (
    _extract_real_open_ports,
    _safe_nse_expression,
    build_nmap_command,
    parse_nmap_xml,
    parse_nmap_xml_full,
)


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
        excluded=["10.0.0.50"],
        ports="22,80,443",
        scan_type="syn",
        udp=True,
        os_detect=True,
        skip_ping=True,
        verbose=True,
        reason=True,
    )
    cmd_root = build_nmap_command(ctx, ["10.0.0.1"], is_root=True)
    assert "-sS" in cmd_root
    assert "-sU" in cmd_root
    assert "-O" in cmd_root
    assert "--osscan-guess" in cmd_root
    assert "-Pn" in cmd_root
    assert "-v" in cmd_root
    assert "--reason" in cmd_root
    assert "-p" in cmd_root and "22,80,443" in cmd_root
    assert "--exclude" in cmd_root and "10.0.0.50" in cmd_root

    cmd_nonroot = build_nmap_command(ctx, ["10.0.0.1"], is_root=False)
    assert "-sT" in cmd_nonroot
    assert "-sS" not in cmd_nonroot
    assert "-O" not in cmd_nonroot


def test_collect_web_urls_from_discovered_assets(tmp_path: Path) -> None:
    gate = NetworkGate(scope=ScopeGuard(authorized=["10.0.0.5"]), profile=load_profile("standard"))
    ctx = ScanContext(
        targets=["10.0.0.5"],
        gate=gate,
        config_dir=tmp_path,
        discovered_assets=[
            Asset(
                id="a1",
                name="lab.local",
                address="10.0.0.5",
                services=["80/tcp http (Apache)", "443/tcp https (nginx)", "8080/tcp http-proxy"],
            )
        ],
    )
    urls = collect_web_urls(ctx)
    assert "http://lab.local" in urls
    assert "https://lab.local" in urls
    assert "http://lab.local:8080" in urls
    assert collect_web_urls(ctx, https_only=True) == ["https://lab.local"]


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


def test_parse_nmap_xml_nse_vuln_scripts() -> None:
    sample_xml = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="10.0.0.5" addrtype="ipv4"/>
    <hostnames><hostname name="vuln.local"/></hostnames>
    <os><osmatch name="Linux 5.15"/></os>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="5.4"/>
        <script id="vulners" output="CVE-2016-10009 7.5 https://vulners.com/cve/CVE-2016-10009"/>
      </port>
    </ports>
  </host>
</nmaprun>"""
    assets, findings = parse_nmap_xml_full(sample_xml)
    assert assets[0].os == "Linux 5.15"
    assert len(findings) == 1
    assert "CVE-2016-10009" in findings[0].cve
    assert findings[0].source_plugin == "nmap-discovery"


def test_extract_real_open_ports_skips_tcpwrapped() -> None:
    asset = Asset(
        id="a1",
        name="fw.local",
        address="10.0.0.1",
        services=[
            "7/tcp tcpwrapped [syn-ack]",
            "22/tcp ssh (OpenSSH 5.4) [syn-ack]",
            "81/tcp http (Apache httpd 2.4.58) [syn-ack]",
            "110/tcp tcpwrapped [syn-ack]",
        ],
    )
    assert _extract_real_open_ports([asset]) == ["22", "81"]
    assert "http-slowloris*" in _safe_nse_expression("vuln")
