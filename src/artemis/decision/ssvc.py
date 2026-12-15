"""SSVC (Stakeholder-Specific Vulnerability Categorization) decision engine."""

from __future__ import annotations

from artemis.models import Finding, SSVCAction, Severity


def compute_ssvc_action(
    *,
    severity: Severity,
    has_kev: bool,
    epss: float | None,
    exposed: bool = True,
) -> SSVCAction:
    """Determine explicit remediation priority without mutating confidence or raw CVSS."""
    high_epss = epss is not None and epss >= 0.10
    if has_kev and (exposed or severity in {Severity.CRITICAL, Severity.HIGH}):
        return SSVCAction.ACT
    if (severity == Severity.CRITICAL and (exposed or high_epss)) or (
        severity == Severity.HIGH and high_epss and exposed
    ):
        return SSVCAction.ATTEND
    if severity in {Severity.HIGH, Severity.MEDIUM} and exposed:
        return SSVCAction.TRACK_STAR
    return SSVCAction.TRACK


def enrich_findings_with_ssvc(findings: list[Finding], *, exposed: bool = True) -> list[Finding]:
    for f in findings:
        f.ssvc_action = compute_ssvc_action(
            severity=f.severity,
            has_kev=f.kev is not None,
            epss=f.epss,
            exposed=exposed,
        )
    return findings
