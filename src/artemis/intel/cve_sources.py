"""External vulnerability intelligence source clients (CISA KEV, EPSS, NVD 2.0, OSV.dev, CVE List V5, GHSA, Debian)."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import httpx

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns"
DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"
CVE_ORG_URL = "https://cveawg.mitre.org/api/cve"
GHSA_API_URL = "https://api.github.com/advisories"


async def fetch_with_backoff(
    client: httpx.AsyncClient,
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    json_body: dict[str, Any] | None = None,
    retries: int = 3,
) -> httpx.Response:
    """HTTP request with exponential backoff for rate-limited intelligence APIs."""
    delay = 1.0
    last_exc: Exception | None = None
    for attempt in range(retries):
        try:
            resp = await client.request(
                method, url, headers=headers, params=params, json=json_body
            )
            if resp.status_code in {429, 503} and attempt < retries - 1:
                await asyncio.sleep(delay)
                delay *= 2
                continue
            resp.raise_for_status()
            return resp
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt < retries - 1:
                await asyncio.sleep(delay)
                delay *= 2
    assert last_exc is not None
    raise last_exc


async def fetch_cisa_kev(client: httpx.AsyncClient) -> dict[str, Any]:
    resp = await fetch_with_backoff(client, CISA_KEV_URL)
    return resp.json()


async def fetch_epss_for_cves(client: httpx.AsyncClient, cve_ids: list[str]) -> list[dict[str, Any]]:
    if not cve_ids:
        return []
    results: list[dict[str, Any]] = []
    for i in range(0, len(cve_ids), 50):
        batch = ",".join(cve_ids[i : i + 50])
        resp = await fetch_with_backoff(client, FIRST_EPSS_URL, params={"cve": batch})
        results.extend(resp.json().get("data", []))
    return results


def cpe22_to_cpe23(cpe: str) -> str:
    """Convert Nmap CPE 2.2 (cpe:/a:vendor:product:ver) to CPE 2.3 format for NVD API 2.0."""
    raw = cpe.strip()
    if raw.startswith("cpe:2.3:"):
        return raw
    if not raw.startswith("cpe:/"):
        return raw
    parts = raw[5:].split(":")
    while len(parts) < 11:
        parts.append("*")
    return "cpe:2.3:" + ":".join(parts[:11])


def extract_nvd_cve_record(item: dict[str, Any], product_hint: str) -> dict[str, Any] | None:
    """Normalize a single NVD 2.0 vulnerability object for cve_cache storage."""
    cve = item.get("cve", {})
    cve_id = cve.get("id")
    if not cve_id:
        return None
    descs = cve.get("descriptions", [])
    desc = next((d["value"] for d in descs if d.get("lang") == "en"), "") or (
        descs[0].get("value", "") if descs else ""
    )
    metrics = cve.get("metrics", {})
    cvss_ver = "3.1"
    cvss_score: float | None = None
    cvss_vec = ""
    for key, ver_label in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key)
        if arr:
            cvss_data = arr[0].get("cvssData", {})
            cvss_ver = ver_label
            cvss_score = cvss_data.get("baseScore")
            cvss_vec = cvss_data.get("vectorString", "")
            break

    refs = [
        r["url"]
        for r in cve.get("references", [])
        if str(r.get("url", "")).startswith("https://")
    ][:5]
    return {
        "cve_id": cve_id,
        "cvss_version": cvss_ver,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vec,
        "description": desc,
        "product_hint": product_hint,
        "references": refs,
    }


async def fetch_nvd_by_cpe(client: httpx.AsyncClient, cpe_name: str) -> list[dict[str, Any]]:
    api_key = os.environ.get("ARTEMIS_NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    cpe23 = cpe22_to_cpe23(cpe_name)
    resp = await fetch_with_backoff(
        client,
        NVD_API_URL,
        headers=headers,
        params={"cpeName": cpe23, "resultsPerPage": 15},
    )
    return resp.json().get("vulnerabilities", [])


async def fetch_nvd_by_keyword(client: httpx.AsyncClient, keyword: str) -> list[dict[str, Any]]:
    api_key = os.environ.get("ARTEMIS_NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}
    resp = await fetch_with_backoff(
        client,
        NVD_API_URL,
        headers=headers,
        params={"keywordSearch": keyword, "resultsPerPage": 10},
    )
    return resp.json().get("vulnerabilities", [])


async def fetch_osv_batch(
    client: httpx.AsyncClient, queries: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not queries:
        return []
    resp = await fetch_with_backoff(client, OSV_BATCH_URL, method="POST", json_body={"queries": queries})
    return resp.json().get("results", [])


async def fetch_osv_vuln(client: httpx.AsyncClient, vuln_id: str) -> dict[str, Any]:
    """Fetch full OSV.dev advisory details by OSV/GHSA/CVE ID."""
    resp = await fetch_with_backoff(client, f"{OSV_VULN_URL}/{vuln_id}")
    return resp.json()


def extract_osv_record(vuln: dict[str, Any], product_hint: str) -> dict[str, Any] | None:
    """Normalize an OSV.dev vulnerability object for cve_cache storage."""
    aliases = [a for a in vuln.get("aliases", []) if str(a).startswith("CVE-")]
    raw_id = str(vuln.get("id", ""))
    cve_id = aliases[0] if aliases else raw_id
    if not cve_id:
        return None
    desc = str(vuln.get("summary") or vuln.get("details") or "").strip()[:1000]
    refs = [
        r["url"]
        for r in vuln.get("references", [])
        if str(r.get("url", "")).startswith("https://")
    ][:5]
    return {
        "cve_id": cve_id,
        "cvss_version": "3.1",
        "cvss_score": None,
        "cvss_vector": "",
        "description": desc,
        "product_hint": product_hint,
        "references": refs,
    }


async def fetch_cve_org(client: httpx.AsyncClient, cve_id: str) -> dict[str, Any] | None:
    """Fetch canonical CVE List V5 record from CVE.org / MITRE."""
    resp = await fetch_with_backoff(client, f"{CVE_ORG_URL}/{cve_id.upper()}")
    return resp.json()


def extract_cve_org_record(item: dict[str, Any], product_hint: str) -> dict[str, Any] | None:
    """Normalize a CVE List V5 JSON record for cve_cache storage."""
    meta = item.get("cveMetadata", {})
    cve_id = meta.get("cveId")
    if not cve_id:
        return None
    cna = item.get("containers", {}).get("cna", {})
    descs = cna.get("descriptions", [])
    desc = next((d.get("value", "") for d in descs if str(d.get("lang", "")).startswith("en")), "") or (
        descs[0].get("value", "") if descs else ""
    )
    cvss_ver = "3.1"
    cvss_score: float | None = None
    cvss_vec = ""
    for m in cna.get("metrics", []):
        for key, ver_label in (("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0")):
            if key in m and isinstance(m[key], dict):
                cvss_ver = ver_label
                cvss_score = m[key].get("baseScore")
                cvss_vec = m[key].get("vectorString", "")
                break
        if cvss_score is not None:
            break
    refs = [
        r["url"]
        for r in cna.get("references", [])
        if str(r.get("url", "")).startswith("https://")
    ][:5]
    return {
        "cve_id": cve_id,
        "cvss_version": cvss_ver,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vec,
        "description": desc,
        "product_hint": product_hint,
        "references": refs,
    }


async def fetch_ghsa_advisories(
    client: httpx.AsyncClient,
    *,
    cve_id: str | None = None,
    affects: str | None = None,
) -> list[dict[str, Any]]:
    """Query the public GitHub Advisory Database (GHSA) REST API."""
    params: dict[str, Any] = {"per_page": 10}
    if cve_id:
        params["cve_id"] = cve_id.upper()
    if affects:
        params["affects"] = affects
    headers = {"Accept": "application/vnd.github+json"}
    gh_token = os.environ.get("GITHUB_TOKEN") or os.environ.get("ARTEMIS_GITHUB_TOKEN")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    resp = await fetch_with_backoff(client, GHSA_API_URL, headers=headers, params=params)
    data = resp.json()
    return data if isinstance(data, list) else []


def extract_ghsa_record(item: dict[str, Any], product_hint: str) -> dict[str, Any] | None:
    """Normalize a GitHub Advisory Database (GHSA) entry for cve_cache storage."""
    cve_id = item.get("cve_id") or item.get("ghsa_id")
    if not cve_id:
        return None
    cvss = item.get("cvss") or {}
    refs = [
        r
        for r in [item.get("html_url"), *(item.get("references") or [])]
        if isinstance(r, str) and r.startswith("https://")
    ][:5]
    return {
        "cve_id": cve_id,
        "cvss_version": "3.1",
        "cvss_score": cvss.get("score"),
        "cvss_vector": cvss.get("vector_string", "") or "",
        "description": str(item.get("summary") or item.get("description") or "").strip()[:1000],
        "product_hint": product_hint,
        "references": refs,
    }
