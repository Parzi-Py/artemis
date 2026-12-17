"""Local SQLite storage with restrictive permissions (0700/0600), intel cache, and purge."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from artemis.models import ScanReport

DEFAULT_DATA_DIR = Path.home() / ".local" / "share" / "artemis"


def _secure_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _secure_file(path: Path) -> None:
    if path.exists():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


class ArtemisDB:
    """SQLite persistence for scan reports, intelligence datasets, and provenance."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (DEFAULT_DATA_DIR / "artemis.db")
        _secure_mkdir(self.db_path.parent)
        self._init_schema()
        _secure_file(self.db_path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    created_utc TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    report_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS intel_provenance (
                    source TEXT PRIMARY KEY,
                    fetched_utc TEXT NOT NULL,
                    dataset_version TEXT NOT NULL,
                    record_count INTEGER NOT NULL,
                    sha256 TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS kev_entries (
                    cve_id TEXT PRIMARY KEY,
                    vendor TEXT,
                    product TEXT,
                    due_date TEXT NOT NULL,
                    short_description TEXT
                );

                CREATE TABLE IF NOT EXISTS epss_scores (
                    cve_id TEXT PRIMARY KEY,
                    epss REAL NOT NULL,
                    percentile REAL
                );

                CREATE TABLE IF NOT EXISTS distro_advisories (
                    distro TEXT NOT NULL,
                    release TEXT NOT NULL,
                    package TEXT NOT NULL,
                    cve_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    fixed_version TEXT,
                    PRIMARY KEY (distro, release, package, cve_id)
                );

                CREATE TABLE IF NOT EXISTS cve_cache (
                    cve_id TEXT PRIMARY KEY,
                    cvss_version TEXT,
                    cvss_score REAL,
                    cvss_vector TEXT,
                    description TEXT,
                    product_hint TEXT,
                    references_json TEXT
                );
                """
            )

    def save_scan(self, report: ScanReport) -> None:
        created = report.report.generated_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans (scan_id, created_utc, profile, report_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    report.report.scan_id,
                    created,
                    report.report.profile,
                    report.model_dump_json(),
                ),
            )
        _secure_file(self.db_path)

    def load_scan(self, scan_id: str) -> ScanReport | None:
        with self._connect() as conn:
            row = conn.execute("SELECT report_json FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None
        return ScanReport.model_validate_json(row["report_json"])

    def list_scans(self) -> list[dict[str, str]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT scan_id, created_utc, profile FROM scans ORDER BY created_utc DESC"
            ).fetchall()
        return [dict(r) for r in rows]

    def purge_scans(self, *, older_than_days: int = 30, delete_all: bool = False) -> int:
        with self._connect() as conn:
            if delete_all:
                cur = conn.execute("DELETE FROM scans")
                return cur.rowcount
            cutoff = (datetime.now(timezone.utc) - timedelta(days=older_than_days)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            cur = conn.execute("DELETE FROM scans WHERE created_utc < ?", (cutoff,))
            return cur.rowcount

    def record_provenance(
        self,
        *,
        source: str,
        dataset_version: str,
        record_count: int,
        sha256: str,
    ) -> None:
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO intel_provenance (source, fetched_utc, dataset_version, record_count, sha256)
                VALUES (?, ?, ?, ?, ?)
                """,
                (source, now, dataset_version, record_count, sha256),
            )

    def get_provenance(self) -> dict[str, str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT source, dataset_version FROM intel_provenance").fetchall()
        return {r["source"]: r["dataset_version"] for r in rows}

    def needs_daily_sync(self, max_age_hours: int = 24) -> bool:
        """Return True if the intelligence DB has never been synced or is older than max_age_hours."""
        with self._connect() as conn:
            row = conn.execute("SELECT MAX(fetched_utc) AS last_fetch FROM intel_provenance").fetchone()
        last_fetch = row["last_fetch"] if row else None
        if not last_fetch:
            return True
        try:
            last_dt = datetime.strptime(str(last_fetch), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return True
        return (datetime.now(timezone.utc) - last_dt).total_seconds() >= max_age_hours * 3600
