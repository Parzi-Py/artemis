"""Intelligence DB synchronization (update-db) and air-gapped export/import with SHA-256."""

from __future__ import annotations

import hashlib
import os
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import httpx

from artemis.intel.cve_sources import (
    DEBIAN_TRACKER_URL,
    fetch_cisa_kev,
    fetch_epss_for_cves,
    fetch_with_backoff,
)
from artemis.intel.distro_tracker import ingest_debian_tracker_json
from artemis.storage.db import ArtemisDB


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


async def update_intelligence_db(
    db: ArtemisDB,
    *,
    sources: list[str] | None = None,
    debian_release: str = "bookworm",
) -> dict[str, int]:
    """Synchronize selected intelligence feeds into the local SQLite database."""
    wanted = set(sources) if sources else {"kev", "epss", "debian"}
    counts: dict[str, int] = {}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    async with httpx.AsyncClient(timeout=30.0, verify=True) as client:
        kev_cves: list[str] = []
        if "kev" in wanted:
            kev_data = await fetch_cisa_kev(client)
            vulns = kev_data.get("vulnerabilities", [])
            rows = [
                (
                    v.get("cveID", ""),
                    v.get("vendorProject", ""),
                    v.get("product", ""),
                    v.get("dueDate", ""),
                    v.get("shortDescription", ""),
                )
                for v in vulns
                if v.get("cveID")
            ]
            with db._connect() as conn:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO kev_entries
                    (cve_id, vendor, product, due_date, short_description)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    rows,
                )
            kev_cves = [r[0] for r in rows]
            db.record_provenance(
                source="CISA-KEV",
                dataset_version=str(kev_data.get("catalogVersion", today)),
                record_count=len(rows),
                sha256="online-sync",
            )
            counts["kev"] = len(rows)

        if "epss" in wanted:
            if not kev_cves:
                with db._connect() as conn:
                    kev_cves = [r["cve_id"] for r in conn.execute("SELECT cve_id FROM kev_entries").fetchall()]
            epss_rows = await fetch_epss_for_cves(client, kev_cves[:200])
            parsed_epss = [
                (
                    e["cve"],
                    float(e["epss"]),
                    float(e.get("percentile", 0.0)),
                )
                for e in epss_rows
                if "cve" in e and "epss" in e
            ]
            with db._connect() as conn:
                conn.executemany(
                    "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile) VALUES (?, ?, ?)",
                    parsed_epss,
                )
            db.record_provenance(
                source="FIRST-EPSS",
                dataset_version=today,
                record_count=len(parsed_epss),
                sha256="online-sync",
            )
            counts["epss"] = len(parsed_epss)

        if "debian" in wanted:
            resp = await fetch_with_backoff(client, DEBIAN_TRACKER_URL)
            n_adv = ingest_debian_tracker_json(db, resp.json(), release=debian_release)
            db.record_provenance(
                source=f"Debian-{debian_release}",
                dataset_version=today,
                record_count=n_adv,
                sha256="online-sync",
            )
            counts["debian"] = n_adv

    return counts


def export_db_bundle(db: ArtemisDB, output_bundle: Path) -> tuple[Path, Path]:
    """Export SQLite database as a tar.gz bundle with a companion .sha256 manifest."""
    output_bundle.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(output_bundle, "w:gz") as tar:
        tar.add(db.db_path, arcname="artemis.db")
    digest = _sha256_file(output_bundle)
    manifest = output_bundle.with_suffix(output_bundle.suffix + ".sha256")
    manifest.write_text(f"{digest}  {output_bundle.name}\n", encoding="utf-8")
    return output_bundle, manifest


def import_db_bundle(bundle_path: Path, target_db_path: Path) -> str:
    """Verify companion .sha256 manifest and safely extract artemis.db."""
    manifest = bundle_path.with_suffix(bundle_path.suffix + ".sha256")
    if not manifest.is_file():
        raise FileNotFoundError(f"Missing SHA-256 manifest: {manifest}")
    expected = manifest.read_text(encoding="utf-8").strip().split()[0]
    actual = _sha256_file(bundle_path)
    if expected.lower() != actual.lower():
        raise ValueError(f"SHA-256 mismatch: expected {expected}, got {actual}")

    target_db_path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle_path, "r:gz") as tar:
        member = tar.getmember("artemis.db")
        extracted = tar.extractfile(member)
        if extracted is None:
            raise ValueError("Bundle does not contain artemis.db")
        target_db_path.write_bytes(extracted.read())
    try:
        os.chmod(target_db_path, 0o600)
    except OSError:
        pass
    return actual
