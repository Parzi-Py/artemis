"""Parsers for Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF, and Greenbone XML."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from artemis.models import Asset, Confidence, Finding, FindingStatus, Severity
from artemis.plugins.nmap_adapter import parse_nmap_xml_full
from artemis.storage.redaction import redact_text

SUPPORTED_IMPORT_FORMATS = (
    "nmap-xml",
    "nuclei-jsonl",
    "testssl-json",
    "zap-json",
    "burp-xml",
    "sarif",
    "greenbone",
)


def _norm_severity(val: str) -> Severity:
    v = val.strip().lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "error": Severity.HIGH,
        "warning": Severity.MEDIUM,
        "note": Severity.LOW,
    }
    return mapping.get(v, Severity.INFO)


def _import_nuclei_jsonl(text: str) -> tuple[list[Asset], list[Finding]]:
    findings: list[Finding] = []
    assets_map: dict[str, Asset] = {}
    for idx, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        item = json.loads(line)
        info = item.get("info", {})
        matched = str(item.get("matched-at", item.get("host", "unknown")))
        host = urlparse(matched).hostname or matched
        assets_map.setdefault(host, Asset(id=f"asset-{host}", name=host, address=host))
        cls = info.get("classification", {})
        cves = cls.get("cve-id") or []
        cwes = cls.get("cwe-id") or []
        refs = [r for r in (info.get("reference") or []) if str(r).startswith("https://")]
        findings.append(
            Finding(
                id=f"IMP-NUC-{idx:03d}",
                title=str(info.get("name", item.get("template-id", "Nuclei Finding"))),
                severity=_norm_severity(str(info.get("severity", "info"))),
                status=FindingStatus.CONFIRMED,
                confidence=Confidence.HIGH,
                source_plugin="import:nuclei-jsonl",
                evidence_type="Nuclei JSONL Import",
                asset=host,
                location=matched,
                cve=cves if isinstance(cves, list) else [cves],
                cwe=cwes if isinstance(cwes, list) else [cwes],
                description=str(info.get("description", "Imported from Nuclei JSONL.")),
                evidence=redact_text(str(item.get("matcher-name") or matched)),
                remediation=str(info.get("remediation", "Review vendor advisory.")),
                references=refs,
            )
        )
    return list(assets_map.values()), findings


def _import_testssl_json(text: str) -> tuple[list[Asset], list[Finding]]:
    data = json.loads(text)
    findings: list[Finding] = []
    assets_map: dict[str, Asset] = {}
    for idx, item in enumerate(data if isinstance(data, list) else [], start=1):
        sev_raw = str(item.get("severity", "OK")).upper()
        if sev_raw not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            continue
        loc = str(item.get("ip", item.get("fqdn", "tls-target")))
        host = loc.split("/")[0].split(":")[0]
        assets_map.setdefault(host, Asset(id=f"asset-{host}", name=host, address=host))
        findings.append(
            Finding(
                id=f"IMP-TLS-{idx:03d}",
                title=f"TLS Issue: {item.get('id', 'unknown')}",
                severity=_norm_severity(sev_raw),
                status=FindingStatus.CONFIRMED,
                confidence=Confidence.HIGH,
                source_plugin="import:testssl-json",
                evidence_type="testssl.sh JSON Import",
                asset=host,
                location=loc,
                cve=[item["cve"]] if item.get("cve") else [],
                cwe=[item["cwe"]] if item.get("cwe") else [],
                description=str(item.get("finding", "TLS configuration weakness.")),
                evidence=redact_text(json.dumps(item, indent=2)),
                remediation="Enforce TLS 1.2+/1.3 and strong cipher suites.",
            )
        )
    return list(assets_map.values()), findings


def _import_zap_json(text: str) -> tuple[list[Asset], list[Finding]]:
    data = json.loads(text)
    findings: list[Finding] = []
    assets_map: dict[str, Asset] = {}
    counter = 1
    for site in data.get("site", []):
        host = str(site.get("@host", site.get("@name", "web-target")))
        assets_map.setdefault(host, Asset(id=f"asset-{host}", name=host, address=host))
        for alert in site.get("alerts", []):
            risk = str(alert.get("riskdesc", "Informational")).split()[0]
            instances = alert.get("instances", [])
            loc = instances[0].get("uri", host) if instances else host
            cwe_id = alert.get("cweid")
            findings.append(
                Finding(
                    id=f"IMP-ZAP-{counter:03d}",
                    title=str(alert.get("name", alert.get("alert", "ZAP Alert"))),
                    severity=_norm_severity(risk),
                    status=FindingStatus.VERIFY,
                    confidence=Confidence.MEDIUM,
                    source_plugin="import:zap-json",
                    evidence_type="OWASP ZAP JSON Import",
                    asset=host,
                    location=str(loc),
                    cwe=[f"CWE-{cwe_id}"] if cwe_id else [],
                    description=str(alert.get("desc", "Imported from OWASP ZAP.")),
                    evidence=redact_text(str(instances[0].get("evidence", loc) if instances else loc)),
                    remediation=str(alert.get("solution", "Review OWASP ZAP remediation guidance.")),
                )
            )
            counter += 1
    return list(assets_map.values()), findings


def _import_burp_xml(text: str) -> tuple[list[Asset], list[Finding]]:
    root = ET.fromstring(text)
    findings: list[Finding] = []
    assets_map: dict[str, Asset] = {}
    for idx, issue in enumerate(root.findall("issue"), start=1):
        host = issue.findtext("host", default="burp-target")
        path = issue.findtext("path", default="/")
        name = issue.findtext("name", default="Burp Issue")
        sev = issue.findtext("severity", default="Information")
        detail = issue.findtext("issueDetail") or issue.findtext("issueBackground") or name
        remed = issue.findtext("remediationBackground") or "Review Burp Suite remediation advice."
        assets_map.setdefault(host, Asset(id=f"asset-{host}", name=host, address=host))
        findings.append(
            Finding(
                id=f"IMP-BRP-{idx:03d}",
                title=name,
                severity=_norm_severity(sev),
                status=FindingStatus.VERIFY,
                confidence=Confidence.MEDIUM,
                source_plugin="import:burp-xml",
                evidence_type="Burp Suite XML Import",
                asset=host,
                location=f"{host}{path}",
                description=detail,
                evidence=redact_text(detail),
                remediation=remed,
            )
        )
    return list(assets_map.values()), findings


def _import_sarif(text: str) -> tuple[list[Asset], list[Finding]]:
    data = json.loads(text)
    findings: list[Finding] = []
    assets_map: dict[str, Asset] = {}
    counter = 1
    for run in data.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", []) if "id" in r}
        for res in run.get("results", []):
            rule_id = str(res.get("ruleId", f"SARIF-{counter}"))
            rule = rules.get(rule_id, {})
            locs = res.get("locations", [])
            uri = (
                locs[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "unknown")
                if locs
                else "unknown"
            )
            host = urlparse(uri).hostname or uri
            assets_map.setdefault(host, Asset(id=f"asset-{host}", name=host, address=host))
            msg = res.get("message", {}).get("text", rule.get("name", rule_id))
            findings.append(
                Finding(
                    id=f"IMP-SRF-{counter:03d}",
                    title=str(rule.get("name", rule_id)),
                    severity=_norm_severity(str(res.get("level", "warning"))),
                    status=FindingStatus.VERIFY,
                    confidence=Confidence.MEDIUM,
                    source_plugin="import:sarif",
                    evidence_type="SARIF 2.1.0 Import",
                    asset=host,
                    location=str(uri),
                    cve=[rule_id] if rule_id.upper().startswith("CVE-") else [],
                    description=str(msg),
                    evidence=redact_text(str(msg)),
                    remediation=str(rule.get("help", {}).get("text", "Review SARIF rule guidance.")),
                )
            )
            counter += 1
    return list(assets_map.values()), findings


def _import_greenbone_xml(text: str) -> tuple[list[Asset], list[Finding]]:
    root = ET.fromstring(text)
    findings: list[Finding] = []
    assets_map: dict[str, Asset] = {}
    for idx, res in enumerate(root.findall(".//result"), start=1):
        host = res.findtext("host", default="unknown").strip()
        port = res.findtext("port", default="general/tcp").strip()
        name = res.findtext("name", default="OpenVAS Finding").strip()
        threat = res.findtext("threat", default="Log").strip()
        desc = res.findtext("description", default=name).strip()
        assets_map.setdefault(host, Asset(id=f"asset-{host}", name=host, address=host))
        cves = [
            ref.attrib["id"]
            for ref in res.findall(".//nvt/refs/ref[@type='cve']")
            if "id" in ref.attrib
        ]
        findings.append(
            Finding(
                id=f"IMP-GVM-{idx:03d}",
                title=name,
                severity=_norm_severity(threat),
                status=FindingStatus.VERIFY,
                confidence=Confidence.MEDIUM,
                source_plugin="import:greenbone",
                evidence_type="Greenbone/OpenVAS XML Import",
                asset=host,
                location=f"{host}:{port}",
                cve=cves,
                description=desc,
                evidence=redact_text(desc),
                remediation="Apply vendor security updates or configuration hardening.",
            )
        )
    return list(assets_map.values()), findings


def import_external_report(fmt: str, input_file: Path) -> tuple[list[Asset], list[Finding]]:
    """Parse an external scanner report file into normalized Artemis models."""
    fmt_norm = fmt.strip().lower()
    if fmt_norm not in SUPPORTED_IMPORT_FORMATS:
        raise ValueError(f"Unsupported import format: {fmt}. Supported: {', '.join(SUPPORTED_IMPORT_FORMATS)}")
    text = input_file.read_text(encoding="utf-8")

    if fmt_norm == "nmap-xml":
        return parse_nmap_xml_full(text)
    if fmt_norm == "nuclei-jsonl":
        return _import_nuclei_jsonl(text)
    if fmt_norm == "testssl-json":
        return _import_testssl_json(text)
    if fmt_norm == "zap-json":
        return _import_zap_json(text)
    if fmt_norm == "burp-xml":
        return _import_burp_xml(text)
    if fmt_norm == "sarif":
        return _import_sarif(text)
    return _import_greenbone_xml(text)
