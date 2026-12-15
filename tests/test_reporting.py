"""Tests for formal HTML rendering, XSS escaping, HTTPS links, and JSON output."""

from __future__ import annotations

import json

from artemis.models import (
    Asset,
    CVSSInfo,
    Confidence,
    Finding,
    FindingStatus,
    NotTested,
    ReportMeta,
    ScanReport,
    ScopeInfo,
    Severity,
)
from artemis.reporting.console import sanitize_ansi
from artemis.reporting.html_out import render_html
from artemis.reporting.json_out import render_json


def _sample_report() -> ScanReport:
    return ScanReport(
        report=ReportMeta(scan_id="ART-TEST-001", profile="standard"),
        scope=ScopeInfo(authorized=["https://lab.local"]),
        assets=[Asset(id="a1", name="lab.local", address="127.0.0.1", services=["443/tcp https (nginx 1.18.0) [syn-ack]"])],
        findings=[
            Finding(
                id="ART-001",
                title="<script>alert(1)</script> Missing HSTS",
                severity=Severity.MEDIUM,
                status=FindingStatus.CONFIRMED,
                confidence=Confidence.HIGH,
                source_plugin="http-rules",
                evidence_type="HTTP Header",
                asset="lab.local",
                location="https://lab.local",
                cvss=CVSSInfo(score=5.3, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
                description="Header missing",
                evidence="Server: <img src=x onerror=alert(1)>",
                remediation="Enable HSTS",
                references=["https://owasp.org/", "javascript:alert(1)"],
            )
        ],
        not_tested=[NotTested(check="tls-check", asset="lab.local", reason="Phase 2")],
    )


def test_html_escapes_untrusted_input_and_blocks_non_https_links() -> None:
    html = render_html(_sample_report())
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x onerror=alert(1)>" not in html
    assert 'href="https://owasp.org/"' in html
    assert 'href="javascript:alert(1)"' not in html
    assert "Detected Services" in html
    assert "nginx 1.18.0" in html
    assert "syn-ack" in html


def test_json_output_is_valid() -> None:
    raw = render_json(_sample_report())
    data = json.loads(raw)
    assert data["report"]["scan_id"] == "ART-TEST-001"
    assert len(data["findings"]) == 1


def test_sanitize_ansi() -> None:
    assert sanitize_ansi("\x1b[31mFAKE\x1b[0m") == "FAKE"
