"""Cross-scan comparison using Finding.stable_hash (new, persistent, remediated)."""

from __future__ import annotations

from pydantic import BaseModel

from artemis.models import Finding, ScanReport


class ScanDiff(BaseModel):
    baseline_id: str
    current_id: str
    new: list[Finding]
    persistent: list[Finding]
    remediated: list[Finding]


def compute_scan_diff(baseline: ScanReport, current: ScanReport) -> ScanDiff:
    """Compare two ScanReports by stable_hash."""
    base_map = {f.stable_hash: f for f in baseline.findings}
    curr_map = {f.stable_hash: f for f in current.findings}

    new_findings = [f for h, f in curr_map.items() if h not in base_map]
    persistent_findings = [f for h, f in curr_map.items() if h in base_map]
    remediated_findings = [f for h, f in base_map.items() if h not in curr_map]

    return ScanDiff(
        baseline_id=baseline.report.scan_id,
        current_id=current.report.scan_id,
        new=new_findings,
        persistent=persistent_findings,
        remediated=remediated_findings,
    )
