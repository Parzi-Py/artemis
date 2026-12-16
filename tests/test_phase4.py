"""Tests for Phase 4 CPE correlation, formal HTML diff report, and DefectDojo exporter."""

from __future__ import annotations

import json
from pathlib import Path

from artemis.cli import _merge_asset
from artemis.intel.cve_sources import cpe22_to_cpe23, extract_nvd_cve_record
from artemis.intel.matcher import correlate_asset_cpes, enrich_findings_from_db, extract_asset_software
from artemis.models import (
    Asset,
    CVSSInfo,
    Confidence,
    Finding,
    FindingStatus,
    ReportMeta,
    ScanReport,
    ScopeInfo,
    Severity,
)
from artemis.reporting.defectdojo_out import render_defectdojo
from artemis.reporting.diff_html_out import render_diff_html
from artemis.storage.db import ArtemisDB
from artemis.storage.diff import ScanDiff


def test_correlate_asset_cpes_marks_low_confidence_verify(tmp_path: Path) -> None:
    db = ArtemisDB(db_path=tmp_path / "artemis.db")
    with db._connect() as conn:
        conn.execute(
            """
            INSERT INTO cve_cache
            (cve_id, cvss_version, cvss_score, cvss_vector, description, product_hint, references_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2021-23017",
                "3.1",
                7.7,
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                "nginx DNS resolver off-by-one",
                "nginx 1.18.0",
                json.dumps(["https://nvd.nist.gov/vuln/detail/CVE-2021-23017"]),
            ),
        )

    assets = [
        Asset(
            id="a1",
            name="web01",
            address="10.0.0.10",
            cpe=["cpe:/a:igor_sysoev:nginx:1.18.0"],
        )
    ]
    findings = correlate_asset_cpes(db, assets)
    assert len(findings) == 1
    assert findings[0].cve == ["CVE-2021-23017"]
    assert findings[0].confidence == Confidence.LOW
    assert findings[0].status == FindingStatus.VERIFY
    assert findings[0].severity == Severity.HIGH


def test_render_diff_html_escapes_xss() -> None:
    f = Finding(
        id="F-1",
        title="<script>alert(1)</script> Weak TLS",
        severity=Severity.MEDIUM,
        source_plugin="tls-adapter",
        evidence_type="TLS",
        asset="lab.local",
        location="lab.local:443",
        description="desc",
        evidence="ev",
        remediation="fix",
    )
    diff = ScanDiff(baseline_id="BASE-1", current_id="CURR-2", new=[f], persistent=[], remediated=[])
    html = render_diff_html(diff)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "BASE-1" in html and "CURR-2" in html


def test_render_defectdojo_json() -> None:
    rep = ScanReport(
        report=ReportMeta(scan_id="ART-DOJO-1", started_utc="2026-12-15T10:00:00Z"),
        scope=ScopeInfo(authorized=["10.0.0.1"]),
        findings=[
            Finding(
                id="F-1",
                title="Sample Finding",
                severity=Severity.HIGH,
                status=FindingStatus.CONFIRMED,
                confidence=Confidence.HIGH,
                source_plugin="nuclei",
                evidence_type="Template",
                asset="10.0.0.1",
                location="https://10.0.0.1/admin",
                cve=["CVE-2024-1111"],
                cwe=["CWE-284"],
                cvss=CVSSInfo(score=8.1, vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"),
                description="desc",
                evidence="ev",
                remediation="fix",
                references=["https://example.com/advisory"],
            )
        ],
    )
    data = json.loads(render_defectdojo(rep))
    assert len(data["findings"]) == 1
    item = data["findings"][0]
    assert item["severity"] == "High"
    assert item["cve"] == "CVE-2024-1111"
    assert item["cwe"] == 284
    assert item["verified"] is True


def test_cpe22_to_cpe23_and_nvd_record() -> None:
    assert cpe22_to_cpe23("cpe:/a:openbsd:openssh:5.4") == "cpe:2.3:a:openbsd:openssh:5.4:*:*:*:*:*:*:*"
    rec = extract_nvd_cve_record(
        {
            "cve": {
                "id": "CVE-2023-38408",
                "descriptions": [{"lang": "en", "value": "OpenSSH pkcs11 issue"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
                    ]
                },
                "references": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-38408"}],
            }
        },
        "openssh 5.4",
    )
    assert rec is not None
    assert rec["cve_id"] == "CVE-2023-38408"
    assert rec["cvss_score"] == 9.8


def test_merge_asset_preserves_os_and_services() -> None:
    acc: dict[str, Asset] = {}
    _merge_asset(
        acc,
        Asset(id="a1", name="lab.local", address="10.0.0.5", os="Linux 5.15", services=["80/tcp http"], cpe=["cpe:/a:apache:http_server:2.4.58"]),
    )
    _merge_asset(
        acc,
        Asset(id="a2", name="lab.local", address="lab.local", technologies=["Apache"], waf_detected="Cloudflare"),
    )
    assert len(acc) == 1
    merged = acc["10.0.0.5"]
    assert merged.os == "Linux 5.15"
    assert merged.services == ["80/tcp http"]
    assert merged.technologies == ["Apache"]
    assert merged.waf_detected == "Cloudflare"


def test_service_version_extraction_and_cve_correlation(tmp_path: Path) -> None:
    db = ArtemisDB(db_path=tmp_path / "artemis.db")
    with db._connect() as conn:
        conn.execute(
            """
            INSERT INTO cve_cache
            (cve_id, cvss_version, cvss_score, cvss_vector, description, product_hint, references_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "CVE-2016-10009",
                "3.1",
                7.5,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                "OpenSSH agent issue",
                "openssh 5.4",
                json.dumps(["https://nvd.nist.gov/vuln/detail/CVE-2016-10009"]),
            ),
        )

    asset = Asset(
        id="a1",
        name="ual.local",
        address="10.0.0.9",
        services=["22/tcp ssh (OpenSSH 5.4) [syn-ack]", "81/tcp http (Apache httpd 2.4.58) [syn-ack]"],
        technologies=["Microsoft-IIS/10.0"],
    )
    sw = extract_asset_software(asset)
    prods = {(p.lower(), v) for _, p, v, _ in sw}
    assert ("openssh", "5.4") in prods
    assert ("apache", "2.4.58") in prods
    assert ("microsoft-iis", "10.0") in prods

    findings = correlate_asset_cpes(db, [asset])
    assert len(findings) == 1
    assert findings[0].cve == ["CVE-2016-10009"]
    assert findings[0].cvss is not None and findings[0].cvss.score == 7.5

    # Verify NSE finding without CVSS gets CVSS attached from cve_cache
    nse_f = Finding(
        id="NSE-001",
        title="Nmap NSE",
        severity=Severity.MEDIUM,
        source_plugin="nmap-discovery",
        evidence_type="NSE",
        asset="ual.local",
        location="10.0.0.9:22/tcp",
        cve=["CVE-2016-10009"],
        description="desc",
        evidence="ev",
        remediation="fix",
    )
    enriched = enrich_findings_from_db(db, [nse_f])
    assert enriched[0].cvss is not None and enriched[0].cvss.score == 7.5
    assert enriched[0].severity == Severity.HIGH
