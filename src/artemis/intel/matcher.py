"""Correlates discovered CPEs, service versions, and findings with NVD 2.0, EPSS, KEV, and SSVC."""

from __future__ import annotations

import asyncio
import json
import re

import httpx

from artemis.decision.ssvc import enrich_findings_with_ssvc
from artemis.intel.cve_sources import (
    extract_cve_org_record,
    extract_ghsa_record,
    extract_nvd_cve_record,
    extract_osv_record,
    fetch_cve_org,
    fetch_epss_for_cves,
    fetch_ghsa_advisories,
    fetch_nvd_by_cpe,
    fetch_nvd_by_keyword,
    fetch_osv_batch,
    fetch_osv_vuln,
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

_SVC_PAREN_RE = re.compile(r"^(?P<port>\S+)\s+\S+\s+\((?P<prodver>[^)]+)\)")
_PROD_VER_RE = re.compile(r"^(?P<prod>[A-Za-z0-9_.\- /]+?)[/\s]+(?P<ver>\d+(?:\.\d+)+[A-Za-z0-9.\-_]*)$")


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


def _clean_product_name(raw_prod: str) -> str:
    tokens = [t for t in raw_prod.strip().split() if t.lower() not in {"httpd", "server", "daemon", "smbd"}]
    return " ".join(tokens).strip() or raw_prod.strip()


def extract_asset_software(asset: Asset) -> list[tuple[str | None, str, str, str]]:
    """Extract (cpe_or_none, product, version, location) tuples from an Asset's CPEs, services, and technologies."""
    items: list[tuple[str | None, str, str, str]] = []
    seen_hints: set[str] = set()

    for cpe in asset.cpe:
        parts = cpe.split(":")
        if cpe.startswith("cpe:/"):
            prod = parts[3] if len(parts) > 3 else ""
            ver = parts[4] if len(parts) > 4 else ""
        else:
            prod = parts[4] if len(parts) > 4 else ""
            ver = parts[5] if len(parts) > 5 else ""
        prod_clean = prod.replace("_", " ").strip()
        if prod_clean and ver and ver != "*":
            key = f"{prod_clean.lower()}|{ver.lower()}"
            if key not in seen_hints:
                seen_hints.add(key)
                items.append((cpe, prod_clean, ver, cpe))

    for svc in asset.services:
        m = _SVC_PAREN_RE.match(svc.strip())
        if not m:
            continue
        port_loc = m.group("port")
        prodver = m.group("prodver").strip()
        pm = _PROD_VER_RE.match(prodver)
        if not pm:
            continue
        prod_clean = _clean_product_name(pm.group("prod"))
        ver = pm.group("ver").strip()
        key = f"{prod_clean.lower()}|{ver.lower()}"
        if prod_clean and ver and key not in seen_hints:
            seen_hints.add(key)
            items.append((None, prod_clean, ver, f"{asset.address}:{port_loc}"))

    for tech in asset.technologies:
        pm = _PROD_VER_RE.match(tech.strip())
        if not pm:
            continue
        prod_clean = _clean_product_name(pm.group("prod"))
        ver = pm.group("ver").strip()
        key = f"{prod_clean.lower()}|{ver.lower()}"
        if prod_clean and ver and key not in seen_hints:
            seen_hints.add(key)
            items.append((None, prod_clean, ver, asset.name))

    return items


async def lookup_cpes_in_nvd(db: ArtemisDB, assets: list[Asset]) -> int:
    """Query NVD 2.0 (and FIRST EPSS) for discovered CPEs and service versions not yet cached."""
    software_queries: list[tuple[str | None, str, str]] = []
    seen: set[str] = set()
    for asset in assets:
        for cpe, prod, ver, _ in extract_asset_software(asset):
            hint = f"{prod} {ver}".strip().lower()
            if hint not in seen:
                seen.add(hint)
                software_queries.append((cpe, prod, ver))

    if not software_queries:
        return 0

    added = 0
    new_cves: list[str] = []
    async with httpx.AsyncClient(timeout=20.0, verify=True) as client:
        for cpe, prod, ver in software_queries[:15]:
            hint = f"{prod} {ver}".strip().lower()
            with db._connect() as conn:
                exists = conn.execute(
                    "SELECT 1 FROM cve_cache WHERE lower(product_hint) = ? LIMIT 1",
                    (hint,),
                ).fetchone()
            if exists is not None:
                continue

            vulns: list[dict] = []
            try:
                if cpe:
                    vulns = await fetch_nvd_by_cpe(client, cpe)
                if not vulns:
                    vulns = await fetch_nvd_by_keyword(client, f"{prod} {ver}")
            except Exception:
                vulns = []

            records: list[dict] = []
            for item in vulns:
                rec = extract_nvd_cve_record(item, hint)
                if rec is not None:
                    records.append(rec)

            # Fallback/complement with OSV.dev & GHSA when NVD has no matches
            if not records:
                pkg_name = prod.strip().lower().replace(" ", "-")
                try:
                    osv_res = await fetch_osv_batch(
                        client, [{"package": {"name": pkg_name}, "version": ver}]
                    )
                    for bucket in osv_res:
                        for v_stub in bucket.get("vulns", [])[:5]:
                            vid = v_stub.get("id")
                            if not vid:
                                continue
                            full_v = await fetch_osv_vuln(client, vid)
                            rec = extract_osv_record(full_v, hint)
                            if rec is not None:
                                if rec["cvss_score"] is None and str(rec["cve_id"]).startswith("CVE-"):
                                    try:
                                        org_raw = await fetch_cve_org(client, rec["cve_id"])
                                        org_rec = extract_cve_org_record(org_raw or {}, hint)
                                        if org_rec and org_rec["cvss_score"] is not None:
                                            rec["cvss_score"] = org_rec["cvss_score"]
                                            rec["cvss_version"] = org_rec["cvss_version"]
                                            rec["cvss_vector"] = org_rec["cvss_vector"]
                                    except Exception:
                                        pass
                                records.append(rec)
                except Exception:
                    pass

                if not records:
                    try:
                        ghsa_items = await fetch_ghsa_advisories(client, affects=pkg_name)
                        for g_item in ghsa_items[:5]:
                            rec = extract_ghsa_record(g_item, hint)
                            if rec is not None:
                                records.append(rec)
                    except Exception:
                        pass

            rows: list[tuple[str, str, float | None, str, str, str, str]] = []
            for rec in records:
                new_cves.append(rec["cve_id"])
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

        if new_cves:
            try:
                epss_rows = await fetch_epss_for_cves(client, sorted(set(new_cves)))
                parsed_epss = [
                    (e["cve"], float(e["epss"]), float(e.get("percentile", 0.0)))
                    for e in epss_rows
                    if "cve" in e and "epss" in e
                ]
                if parsed_epss:
                    with db._connect() as conn:
                        conn.executemany(
                            "INSERT OR REPLACE INTO epss_scores (cve_id, epss, percentile) VALUES (?, ?, ?)",
                            parsed_epss,
                        )
            except Exception:
                pass

    return added


def correlate_asset_cpes(db: ArtemisDB, assets: list[Asset]) -> list[Finding]:
    """Match discovered Asset CPEs and service versions against local cve_cache.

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
        for _, prod, ver, location in extract_asset_software(asset):
            prod_l = prod.lower()
            ver_l = ver.lower()
            for row in cached:
                hint = str(row["product_hint"] or "").lower()
                if not hint or prod_l not in hint or ver_l not in hint:
                    continue
                cve_id = str(row["cve_id"])
                dedup_key = (asset.name, cve_id)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                score = float(row["cvss_score"]) if row["cvss_score"] is not None else None
                refs_raw = json.loads(row["references_json"]) if row["references_json"] else []
                refs = [r for r in refs_raw if str(r).startswith("https://")]
                findings.append(
                    Finding(
                        id=f"CPE-{counter:03d}",
                        title=f"{cve_id} in {prod} {ver}",
                        severity=_score_to_severity(score),
                        status=FindingStatus.VERIFY,
                        confidence=Confidence.LOW,
                        source_plugin="intel:cve-matcher",
                        evidence_type="Version / CPE Correlation (Verify Backports)",
                        asset=asset.name,
                        location=location,
                        cvss=CVSSInfo(
                            version=str(row["cvss_version"] or "3.1"),
                            score=score if score is not None else 0.0,
                            vector=str(row["cvss_vector"] or ""),
                        )
                        if score is not None
                        else None,
                        cve=[cve_id],
                        description=str(row["description"] or "Matched against local CVE cache via detected service version."),
                        evidence=f"Detected service/version: {prod} {ver} at {location}",
                        remediation=f"Verify patch/backport status for {prod} {ver} and upgrade to a fixed release if vulnerable.",
                        references=refs,
                    )
                )
                counter += 1
    return findings


def enrich_findings_from_db(db: ArtemisDB, findings: list[Finding]) -> list[Finding]:
    """Attach CVSS (from cve_cache if missing), KEV, and EPSS to findings referencing CVEs, then compute SSVC."""
    all_cves = sorted({cve.upper() for f in findings for cve in f.cve})
    if all_cves:
        placeholders = ",".join("?" for _ in all_cves)
        with db._connect() as conn:
            kev_rows = conn.execute(
                f"SELECT cve_id, due_date FROM kev_entries WHERE upper(cve_id) IN ({placeholders})",
                all_cves,
            ).fetchall()
            epss_rows = conn.execute(
                f"SELECT cve_id, epss FROM epss_scores WHERE upper(cve_id) IN ({placeholders})",
                all_cves,
            ).fetchall()
            cache_rows = conn.execute(
                f"SELECT cve_id, cvss_version, cvss_score, cvss_vector FROM cve_cache WHERE upper(cve_id) IN ({placeholders})",
                all_cves,
            ).fetchall()

        kev_map = {r["cve_id"].upper(): r["due_date"] for r in kev_rows}
        epss_map = {r["cve_id"].upper(): float(r["epss"]) for r in epss_rows}
        cvss_map = {
            r["cve_id"].upper(): CVSSInfo(
                version=str(r["cvss_version"] or "3.1"),
                score=float(r["cvss_score"]),
                vector=str(r["cvss_vector"] or ""),
            )
            for r in cache_rows
            if r["cvss_score"] is not None
        }

        for f in findings:
            for cve in f.cve:
                cu = cve.upper()
                if cu in kev_map and f.kev is None:
                    f.kev = KEVInfo(due=kev_map[cu])
                if cu in epss_map:
                    f.epss = max(f.epss or 0.0, epss_map[cu])
                if cu in cvss_map and f.cvss is None:
                    f.cvss = cvss_map[cu]
                    f.severity = _score_to_severity(f.cvss.score)

    return enrich_findings_with_ssvc(findings)
