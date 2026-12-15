"""Debian/Ubuntu Security Tracker integration and Debian version semantics."""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

from artemis.storage.db import ArtemisDB


def _split_debian_version(ver: str) -> tuple[int, str, str]:
    """Split Debian version into (epoch, upstream_version, debian_revision)."""
    epoch = 0
    rest = ver.strip()
    if ":" in rest:
        ep_str, rest = rest.split(":", 1)
        epoch = int(ep_str) if ep_str.isdigit() else 0
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    return epoch, upstream, revision


def _deb_part_key(part: str) -> list[tuple[int, int | str]]:
    """Tokenize Debian version string according to dpkg ordering (~ sorts before anything)."""
    tokens: list[tuple[int, int | str]] = []
    for chunk in re.findall(r"\d+|\D+", part):
        if chunk.isdigit():
            tokens.append((1, int(chunk)))
        else:
            for ch in chunk:
                if ch == "~":
                    tokens.append((0, -1))
                elif ch.isalpha():
                    tokens.append((2, ord(ch)))
                else:
                    tokens.append((3, ord(ch)))
    return tokens


def compare_debian_versions(v1: str, v2: str) -> int:
    """Compare two Debian package versions: return -1 if v1 < v2, 0 if equal, 1 if v1 > v2."""
    if v1 == v2:
        return 0

    if shutil.which("dpkg") is not None:
        lt = subprocess.run(["dpkg", "--compare-versions", v1, "lt", v2], check=False)
        if lt.returncode == 0:
            return -1
        gt = subprocess.run(["dpkg", "--compare-versions", v1, "gt", v2], check=False)
        if gt.returncode == 0:
            return 1
        return 0

    e1, u1, r1 = _split_debian_version(v1)
    e2, u2, r2 = _split_debian_version(v2)
    if e1 != e2:
        return -1 if e1 < e2 else 1

    for a, b in ((u1, u2), (r1, r2)):
        ka, kb = _deb_part_key(a), _deb_part_key(b)
        if ka != kb:
            return -1 if ka < kb else 1
    return 0


def ingest_debian_tracker_json(db: ArtemisDB, data: dict[str, Any], release: str = "bookworm") -> int:
    """Parse Debian Security Tracker JSON format and store advisories for a release."""
    rows: list[tuple[str, str, str, str, str, str | None]] = []
    for pkg_name, cves in data.items():
        if not isinstance(cves, dict):
            continue
        for cve_id, details in cves.items():
            if not isinstance(details, dict):
                continue
            rel_info = details.get("releases", {}).get(release)
            if not isinstance(rel_info, dict):
                continue
            status = str(rel_info.get("status", "open"))
            fixed_ver = rel_info.get("fixed_version")
            rows.append(("debian", release, pkg_name, cve_id, status, fixed_ver))

    with db._connect() as conn:
        conn.executemany(
            """
            INSERT OR REPLACE INTO distro_advisories
            (distro, release, package, cve_id, status, fixed_version)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
    return len(rows)


def check_package_backport_status(
    db: ArtemisDB,
    *,
    distro: str,
    release: str,
    package: str,
    installed_version: str,
) -> list[dict[str, str | bool]]:
    """Evaluate installed package version against known distro advisories (backport-aware)."""
    with db._connect() as conn:
        rows = conn.execute(
            """
            SELECT cve_id, status, fixed_version
            FROM distro_advisories
            WHERE distro = ? AND release = ? AND package = ?
            """,
            (distro.lower(), release.lower(), package.lower()),
        ).fetchall()

    results: list[dict[str, str | bool]] = []
    for row in rows:
        fixed = row["fixed_version"]
        status = row["status"]
        if status == "resolved" and fixed:
            patched = compare_debian_versions(installed_version, fixed) >= 0
        else:
            patched = status == "not-affected"
        results.append(
            {
                "cve_id": row["cve_id"],
                "status": status,
                "fixed_version": fixed or "",
                "is_patched": patched,
            }
        )
    return results
