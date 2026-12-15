"""Tests for Phase 3 importers, SARIF/OCSF/Markdown/OpenVEX exporters, and scan diff."""

from __future__ import annotations

import json
from pathlib import Path

from artemis.decision.vex import apply_openvex, render_openvex
from artemis.models import (
    Asset,
    Confidence,
    Finding,
    FindingStatus,
    ReportMeta,
    ScanReport,
    ScopeInfo,
    Severity,
)
from artemis.plugins.importers import import_external_report
from artemis.reporting.md_out import render_markdown
from artemis.reporting.ocsf_out import render_ocsf_jsonl
from artemis.reporting.sarif_out import render_sarif
from artemis.storage.diff import compute_scan_diff


def _make_finding(fid: str, title: str, cve: str = "CVE-2024-0001") -> Finding:
    return Finding(
        id=fid,
        title=title,
        severity=Severity.HIGH,
        status=FindingStatus.CONFIRMED,
        confidence=Confidence.HIGH,
        source_plugin="nuclei",
        evidence_type="Template",
        asset="lab.local",
        location="https://lab.local/login",
        cve=[cve],
        description="Test description",
        evidence="Test evidence",
        remediation="Patch it",
    )


def test_exporters_sarif_ocsf_md_vex(tmp_path: Path) -> None:
    rep = ScanReport(
        report=ReportMeta(scan_id="ART-P3-1"),
        scope=ScopeInfo(authorized=["https://lab.local"]),
        assets=[Asset(id="a1", name="lab.local", address="10.0.0.1")],
        findings=[_make_finding("F1", "Test Vuln")],
    )

    sarif = json.loads(render_sarif(rep))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1

    ocsf_lines = render_ocsf_jsonl(rep).strip().splitlines()
    assert len(ocsf_lines) == 1
    ocsf_obj = json.loads(ocsf_lines[0])
    assert ocsf_obj["class_uid"] == 2002
    assert ocsf_obj["vulnerabilities"] == [{"cve": {"uid": "CVE-2024-0001"}}]

    md = render_markdown(rep)
    assert "# Vulnerability Assessment Report" in md
    assert "Test Vuln" in md

    vex_doc = json.loads(render_openvex(rep))
    assert vex_doc["statements"][0]["status"] == "affected"

    vex_file = tmp_path / "override.vex.json"
    vex_doc["statements"][0]["status"] = "not_affected"
    vex_file.write_text(json.dumps(vex_doc), encoding="utf-8")
    changed = apply_openvex(rep, vex_file)
    assert changed == 1
    assert rep.findings[0].status == FindingStatus.NOT_AFFECTED


def test_importers_nuclei_zap_burp_greenbone(tmp_path: Path) -> None:
    nuc_file = tmp_path / "nuclei.jsonl"
    nuc_file.write_text(
        json.dumps(
            {
                "template-id": "cve-2024-1234",
                "matched-at": "https://app.local/admin",
                "info": {
                    "name": "Exposed Admin",
                    "severity": "high",
                    "classification": {"cve-id": ["CVE-2024-1234"]},
                },
            }
        )
        + "\n",
        encoding="utf-8",
    )
    assets, findings = import_external_report("nuclei-jsonl", nuc_file)
    assert len(assets) == 1 and len(findings) == 1
    assert findings[0].cve == ["CVE-2024-1234"]

    zap_file = tmp_path / "zap.json"
    zap_file.write_text(
        json.dumps(
            {
                "site": [
                    {
                        "@host": "app.local",
                        "alerts": [
                            {
                                "name": "Missing CSP",
                                "riskdesc": "Medium (Medium)",
                                "cweid": "693",
                                "instances": [{"uri": "https://app.local/"}],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    _, zap_findings = import_external_report("zap-json", zap_file)
    assert len(zap_findings) == 1
    assert zap_findings[0].severity == Severity.MEDIUM

    gvm_file = tmp_path / "gvm.xml"
    gvm_file.write_text(
        """<report><results><result>
        <name>Weak SSH</name><host>10.0.0.5</host><port>22/tcp</port>
        <threat>Medium</threat><description>Weak MAC</description>
        </result></results></report>""",
        encoding="utf-8",
    )
    _, gvm_findings = import_external_report("greenbone", gvm_file)
    assert len(gvm_findings) == 1
    assert gvm_findings[0].asset == "10.0.0.5"


def test_compute_scan_diff() -> None:
    f_persist = _make_finding("F1", "Persistent", "CVE-2024-0001")
    f_remediated = _make_finding("F2", "Fixed", "CVE-2024-0002")
    f_new = _make_finding("F3", "New", "CVE-2024-0003")

    base = ScanReport(
        report=ReportMeta(scan_id="BASE"),
        scope=ScopeInfo(),
        findings=[f_persist, f_remediated],
    )
    curr = ScanReport(
        report=ReportMeta(scan_id="CURR"),
        scope=ScopeInfo(),
        findings=[f_persist, f_new],
    )
    diff = compute_scan_diff(base, curr)
    assert [f.title for f in diff.new] == ["New"]
    assert [f.title for f in diff.persistent] == ["Persistent"]
    assert [f.title for f in diff.remediated] == ["Fixed"]
