"""Correlates discovered CPEs, packages, and findings with local intelligence DB."""

from __future__ import annotations

from artemis.decision.ssvc import enrich_findings_with_ssvc
from artemis.models import Finding, KEVInfo
from artemis.storage.db import ArtemisDB


def enrich_findings_from_db(db: ArtemisDB, findings: list[Finding]) -> list[Finding]:
    """Attach KEV and EPSS intelligence to findings referencing CVEs, then compute SSVC."""
    all_cves = sorted({cve for f in findings for cve in f.cve})
    if all_cves:
        placeholders = ",".join("?" for _ in all_cves)
        with db._connect() as conn:
            kev_rows = conn.execute(
                f"SELECT cve_id, due_date FROM kev_entries WHERE cve_id IN ({placeholders})",
                all_cves,
            ).fetchall()
            epss_rows = conn.execute(
                f"SELECT cve_id, epss FROM epss_scores WHERE cve_id IN ({placeholders})",
                all_cves,
            ).fetchall()

        kev_map = {r["cve_id"]: r["due_date"] for r in kev_rows}
        epss_map = {r["cve_id"]: float(r["epss"]) for r in epss_rows}

        for f in findings:
            for cve in f.cve:
                if cve in kev_map and f.kev is None:
                    f.kev = KEVInfo(due=kev_map[cve])
                if cve in epss_map:
                    f.epss = max(f.epss or 0.0, epss_map[cve])

    return enrich_findings_with_ssvc(findings)
