"""Correlates discovered CPEs, packages, and findings with local intelligence DB."""

from __future__ import annotations

import asyncio
import json

import httpx

from artemis.decision.ssvc import enrich_findings_with_ssvc
from artemis.intel.cve_sources import (
    extract_nvd_cve_record,
    fetch_nvd_by_cpe,
    fetch_nvd_by_keyword,
)
from artemis.models import (
    Asset,
    CVSSInfo,
    Confidence,
    Finding,
    FindingStatus,
    KEVInfo,
    Severity,
)
from artemis.storage.db import ArtemisDB


def _score_to_severity(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


async def lookup_cpes_in_nvd(db: ArtemisDB, assets: list[Asset]) -> int:
    """Query NVD 2.0 for discovered Asset CPEs not yet in cve_cache and store them locally."""
    cpes = sorted({c for a in assets for c in a.cpe if c})
    if not cpes:
        return 0

    added = 0
    async with httpx.AsyncClient(timeout=15.0, verify=True) as client:
        for cpe in cpes[:15]:
            parts = cpe.split(":")
            product = parts[3] if cpe.startswith("cpe:/") and len(parts) > 3 else (parts[4] if len(parts) > 4 else "")
            version = parts[4] if cpe.startswith("cpe:/") and len(parts) > 4 else (parts[5] if len(parts) > 5 else "")
            hint = f"{product} {version}".strip().lower()
            if not hint:
                continue

            with db._connect() as conn:
                exists = conn.execute(
                    "SELECT 1 FROM cve_cache WHERE lower(product_hint) LIKE ? LIMIT 1",
                    (f"%{hint}%",),
                ).fetchone()
            if exists is not None:
                continue

            try:
                vulns = await fetch_nvd_by_cpe(client, cpe)
                if not vulns and product and version:
                    vulns = await fetch_nvd_by_keyword(client, f"{product} {version}")
            except Exception:
                continue

            rows: list[tuple[str, str, float | None, str, str, str, str]] = []
            for item in vulns:
                rec = extract_nvd_cve_record(item, hint)
                if rec is None:
                    continue
                rows.append(
                    (
                        rec["cve_id"],
                        rec["cvss_version"],
                        rec["cvss_score"],
                        rec["cvss_vector"],
                        rec["description"],
                        rec["product_hint"],
                        json.dumps(rec["references"]),
                    )
                )
            if rows:
                with db._connect() as conn:
                    conn.executemany(
                        """
                        INSERT OR REPLACE INTO cve_cache
                        (cve_id, cvss_version, cvss_score, cvss_vector, description, product_hint, references_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        rows,
                    )
                added += len(rows)
            await asyncio.sleep(0.7)
    return added


def correlate_asset_cpes(db: ArtemisDB, assets: list[Asset]) -> list[Finding]:
    """Match discovered Asset CPEs against local cve_cache.

    Banner/CPE-only matches are marked Confidence.LOW and FindingStatus.VERIFY
    so they are never treated as confirmed without backport/manual verification.
    """
    findings: list[Finding] = []
    with db._connect() as conn:
        cached = conn.execute(
            "SELECT cve_id, cvss_version, cvss_score, cvss_vector, description, product_hint, references_json FROM cve_cache"
        ).fetchall()

    if not cached:
        return findings

    counter = 1
    seen: set[tuple[str, str]] = set()
    for asset in assets:
        for cpe in asset.cpe:
            parts = cpe.split(":")
            if cpe.startswith("cpe:/"):
                product_token = parts[3].lower() if len(parts) > 3 else cpe.lower()
                version_token = parts[4].lower() if len(parts) > 4 else ""
            else:
                product_token = parts[4].lower() if len(parts) > 4 else cpe.lower()
                version_token = parts[5].lower() if len(parts) > 5 else ""
            for row in cached:
                hint = str(row["product_hint"] or "").lower()
                if not hint or product_token not in hint:
                    continue
                if version_token and version_token not in hint:
                    continue
                dedup_key = (asset.name, str(row["cve_id"]))
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                score = float(row["cvss_score"]) if row["cvss_score"] is not None else None
                refs_raw = json.loads(row["references_json"]) if row["references_json"] else []
                refs = [r for r in refs_raw if str(r).startswith("https://")]
                findings.append(
                    Finding(
                        id=f"CPE-{counter:03d}",
                        title=f"Potential CVE for {product_token} ({row['cve_id']})",
                        severity=_score_to_severity(score),
                        status=FindingStatus.VERIFY,
                        confidence=Confidence.LOW,
                        source_plugin="intel:cpe-matcher",
                        evidence_type="CPE / Banner Correlation (Verify Backports)",
                        asset=asset.name,
                        location=cpe,
                        cvss=CVSSInfo(
                            version=str(row["cvss_version"] or "3.1"),
                            score=score if score is not None else 0.0,
                            vector=str(row["cvss_vector"] or ""),
                        )
                        if score is not None
                        else None,
                        cve=[str(row["cve_id"])],
                        description=str(row["description"] or "Matched against local CVE cache via CPE."),
                        evidence=f"Detected CPE: {cpe}\nCache hint: {row['product_hint']}",
                        remediation="Verify installed package/patch level (backports may apply) and upgrade if vulnerable.",
                        references=refs,
                    )
                )
                counter += 1
    return findings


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
