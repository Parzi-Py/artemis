"""Tests for Debian backport resolution, SSVC decision matrix, and offline DB bundles."""

from __future__ import annotations

from pathlib import Path

import pytest

from artemis.decision.ssvc import compute_ssvc_action
from artemis.intel.distro_tracker import (
    check_package_backport_status,
    compare_debian_versions,
    ingest_debian_tracker_json,
)
from artemis.intel.matcher import enrich_findings_from_db
from artemis.intel.sync import export_db_bundle, import_db_bundle
from artemis.models import Finding, SSVCAction, Severity
from artemis.storage.db import ArtemisDB


def test_debian_version_comparison_with_backports() -> None:
    assert compare_debian_versions("1:8.9p1-3+deb12u2", "1:8.9p1-3+deb12u1") > 0
    assert compare_debian_versions("1:8.9p1-3", "1:8.9p1-3+deb12u1") < 0
    assert compare_debian_versions("1.0~rc1-1", "1.0-1") < 0


def test_backport_tracker_prevents_false_positive(tmp_path: Path) -> None:
    db = ArtemisDB(db_path=tmp_path / "artemis.db")
    sample_tracker = {
        "openssh": {
            "CVE-2024-6387": {
                "releases": {
                    "bookworm": {
                        "status": "resolved",
                        "fixed_version": "1:9.2p1-2+deb12u3",
                    }
                }
            }
        }
    }
    count = ingest_debian_tracker_json(db, sample_tracker, release="bookworm")
    assert count == 1

    patched = check_package_backport_status(
        db, distro="debian", release="bookworm", package="openssh", installed_version="1:9.2p1-2+deb12u3"
    )
    assert patched[0]["is_patched"] is True

    unpatched = check_package_backport_status(
        db, distro="debian", release="bookworm", package="openssh", installed_version="1:9.2p1-2+deb12u1"
    )
    assert unpatched[0]["is_patched"] is False


def test_ssvc_decision_matrix() -> None:
    assert compute_ssvc_action(severity=Severity.HIGH, has_kev=True, epss=0.01, exposed=True) == SSVCAction.ACT
    assert compute_ssvc_action(severity=Severity.CRITICAL, has_kev=False, epss=0.5, exposed=True) == SSVCAction.ATTEND
    assert compute_ssvc_action(severity=Severity.MEDIUM, has_kev=False, epss=0.01, exposed=True) == SSVCAction.TRACK_STAR
    assert compute_ssvc_action(severity=Severity.LOW, has_kev=False, epss=0.0, exposed=False) == SSVCAction.TRACK


def test_enrich_findings_from_db(tmp_path: Path) -> None:
    db = ArtemisDB(db_path=tmp_path / "artemis.db")
    with db._connect() as conn:
        conn.execute(
            "INSERT INTO kev_entries (cve_id, vendor, product, due_date, short_description) VALUES (?, ?, ?, ?, ?)",
            ("CVE-2024-9999", "vendor", "prod", "2026-01-01", "Test"),
        )
        conn.execute(
            "INSERT INTO epss_scores (cve_id, epss, percentile) VALUES (?, ?, ?)",
            ("CVE-2024-9999", 0.42, 0.95),
        )

    f = Finding(
        id="F-1",
        title="Test CVE",
        severity=Severity.HIGH,
        source_plugin="nuclei",
        evidence_type="Template",
        asset="lab.local",
        location="https://lab.local",
        cve=["CVE-2024-9999"],
        description="desc",
        evidence="ev",
        remediation="patch",
    )
    enriched = enrich_findings_from_db(db, [f])
    assert enriched[0].kev is not None
    assert enriched[0].kev.due == "2026-01-01"
    assert enriched[0].epss == pytest.approx(0.42)
    assert enriched[0].ssvc_action == SSVCAction.ACT


def test_export_and_import_db_sha256_verification(tmp_path: Path) -> None:
    db = ArtemisDB(db_path=tmp_path / "src.db")
    db.record_provenance(source="CISA-KEV", dataset_version="2026.12", record_count=10, sha256="abc")
    bundle, manifest = export_db_bundle(db, tmp_path / "bundle.tar.gz")
    assert bundle.is_file() and manifest.is_file()

    dest_db = tmp_path / "dest.db"
    digest = import_db_bundle(bundle, dest_db)
    assert len(digest) == 64
    assert ArtemisDB(db_path=dest_db).get_provenance()["CISA-KEV"] == "2026.12"

    # Tamper manifest -> must fail
    manifest.write_text("0" * 64 + "  bundle.tar.gz\n", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        import_db_bundle(bundle, tmp_path / "tampered.db")
