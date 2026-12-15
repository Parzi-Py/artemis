"""External vulnerability intelligence source clients (CISA KEV, EPSS, NVD 2.0, OSV.dev)."""

from __future__ import annotations

import asyncio
import os
from typing import Any

import httpx

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
DEBIAN_TRACKER_URL = "https://security-tracker.debian.org/tracker/data/json"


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
