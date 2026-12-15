"""Authenticated SSH package inventory & Debian/Ubuntu backport checker."""

from __future__ import annotations

import asyncio
import shutil
import subprocess

from artemis.intel.distro_tracker import check_package_backport_status
from artemis.models import (
    Asset,
    Confidence,
    Finding,
    FindingStatus,
    NotTested,
    SOCObservabilityEntry,
    Severity,
)
from artemis.plugins.base import PluginBase, PluginResult, ScanContext
from artemis.storage.db import ArtemisDB


def parse_os_release(text: str) -> tuple[str, str]:
    """Extract (distro_id, codename) from /etc/os-release."""
    distro = "debian"
    codename = "bookworm"
    for line in text.splitlines():
        if line.startswith("ID="):
            distro = line.split("=", 1)[1].strip().strip('"').lower()
        elif line.startswith("VERSION_CODENAME="):
            codename = line.split("=", 1)[1].strip().strip('"').lower()
    return distro, codename


class AuthSshPlugin(PluginBase):
    name = "auth-ssh"
    version = "0.1.0"
    description = "Authenticated SSH package inventory & backport-aware CVE check (--auth-ssh)."
    category = "analyzer"
    safety = "safe"
    requires_binaries = ["ssh"]

    async def run(self, ctx: ScanContext) -> PluginResult:
        result = PluginResult()
        if not ctx.auth_ssh:
            return result

        ssh_bin = shutil.which("ssh")
        if ssh_bin is None:
            result.not_tested.append(
                NotTested(check=self.name, asset=ctx.auth_ssh, reason="External binary 'ssh' not found.")
            )
            return result

        cmd = [
            ssh_bin,
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "--",
            ctx.auth_ssh,
            "cat /etc/os-release && echo '---PKGS---' && dpkg-query -W -f='${Package}\\t${Version}\\n'",
        ]
        try:
            proc = await asyncio.to_thread(
                subprocess.run, cmd, capture_output=True, text=True, timeout=30, shell=False, check=False
            )
            if proc.returncode != 0 or "---PKGS---" not in proc.stdout:
                result.not_tested.append(
                    NotTested(
                        check=self.name,
                        asset=ctx.auth_ssh,
                        reason=f"SSH inventory failed (exit {proc.returncode}): {proc.stderr.strip()[:150]}",
                    )
                )
                return result

            os_part, pkgs_part = proc.stdout.split("---PKGS---", 1)
            distro, codename = parse_os_release(os_part)
            result.assets.append(
                Asset(
                    id=f"ssh-{ctx.auth_ssh}",
                    name=ctx.auth_ssh,
                    address=ctx.auth_ssh.split("@")[-1],
                    os=f"{distro} ({codename})",
                )
            )

            db = ArtemisDB()
            counter = 1
            for line in pkgs_part.splitlines():
                if "\t" not in line:
                    continue
                pkg, ver = line.split("\t", 1)
                checks = check_package_backport_status(
                    db, distro=distro, release=codename, package=pkg.strip(), installed_version=ver.strip()
                )
                for c in checks:
                    if c["is_patched"]:
                        continue
                    result.findings.append(
                        Finding(
                            id=f"PKG-{counter:03d}",
                            title=f"Unpatched package {pkg} ({c['cve_id']})",
                            severity=Severity.MEDIUM,
                            status=FindingStatus.CONFIRMED,
                            confidence=Confidence.HIGH,
                            source_plugin=self.name,
                            evidence_type="Authenticated Package Inventory (dpkg-query)",
                            asset=ctx.auth_ssh,
                            location=f"pkg:{pkg}={ver}",
                            cve=[str(c["cve_id"])],
                            description=f"Installed package {pkg} {ver} is unpatched on {distro} {codename}.",
                            evidence=f"Installed: {pkg} {ver}\nDistro status: {c['status']} (fixed: {c['fixed_version'] or 'none'})",
                            remediation=f"Run apt-get update && apt-get install --only-upgrade {pkg}",
                        )
                    )
                    counter += 1

            result.soc_entries.append(
                SOCObservabilityEntry(
                    phase="Analysis (Authenticated)",
                    activity="Read-only SSH package inventory (dpkg-query)",
                    profile=ctx.gate.profile.name,
                    expected_telemetry="Single SSH session executing /etc/os-release and dpkg-query",
                    recommended_sensor="SSH / Auditd process logs",
                )
            )
        except Exception as exc:
            result.not_tested.append(
                NotTested(check=self.name, asset=ctx.auth_ssh, reason=f"SSH error: {exc}")
            )
        return result
