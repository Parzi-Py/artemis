"""Core normalized data contracts for Artemis."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field

from artemis import SCHEMA_VERSION, __version__


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 1,
    Severity.HIGH: 2,
    Severity.MEDIUM: 3,
    Severity.LOW: 4,
    Severity.INFO: 5,
}


class FindingStatus(str, Enum):
    CONFIRMED = "confirmed"
    VERIFY = "verify"
    NOT_AFFECTED = "not_affected"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class SSVCAction(str, Enum):
    ACT = "Act"
    ATTEND = "Attend"
    TRACK_STAR = "Track*"
    TRACK = "Track"


class CVSSInfo(BaseModel):
    version: str = "3.1"
    score: float = Field(ge=0.0, le=10.0)
    vector: str = ""


class KEVInfo(BaseModel):
    due: str


class Asset(BaseModel):
    id: str
    name: str
    address: str
    os: str = "Unknown"
    services: list[str] = Field(default_factory=list)
    cpe: list[str] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)
    waf_detected: str | None = None


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    priority: int = 100
    status: FindingStatus = FindingStatus.VERIFY
    confidence: Confidence = Confidence.MEDIUM
    ssvc_action: SSVCAction | None = None
    source_plugin: str
    evidence_type: str
    asset: str
    location: str
    cvss: CVSSInfo | None = None
    epss: float | None = Field(default=None, ge=0.0, le=1.0)
    kev: KEVInfo | None = None
    cve: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    description: str
    evidence: str
    remediation: str
    references: list[str] = Field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    stable_hash: str = ""

    def compute_stable_hash(self) -> str:
        """Compute a deterministic identity hash for cross-scan diffing."""
        key_id = ",".join(sorted(self.cve)) if self.cve else self.title
        raw = f"{self.asset}|{self.source_plugin}|{key_id}|{self.location}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def model_post_init(self, __context: object) -> None:
        if not self.stable_hash:
            self.stable_hash = self.compute_stable_hash()
        if self.priority == 100:
            self.priority = SEVERITY_ORDER[self.severity]


class NotTested(BaseModel):
    check: str
    asset: str
    reason: str


class ScopeInfo(BaseModel):
    window: str = "Unspecified"
    authorized: list[str] = Field(default_factory=list)
    excluded: list[str] = Field(default_factory=list)


class SOCObservabilityEntry(BaseModel):
    phase: str
    activity: str
    profile: str
    expected_telemetry: str
    recommended_sensor: str


class ReportMeta(BaseModel):
    title: str = "Vulnerability Assessment Report"
    tlp: Literal["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"] = "AMBER"
    scan_id: str
    auth_id: str | None = None
    operator: str | None = None
    profile: str = "standard"
    started_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    finished_utc: str = ""
    generated_utc: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )
    tool_version: str = f"Artemis {__version__}"
    schema_version: str = SCHEMA_VERSION
    dataset_versions: dict[str, str] = Field(default_factory=dict)
    log_sha256: str | None = None
    headline: str = "Assessment completed."


class ScanReport(BaseModel):
    report: ReportMeta
    scope: ScopeInfo
    assets: list[Asset] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    not_tested: list[NotTested] = Field(default_factory=list)
    soc_observability: list[SOCObservabilityEntry] = Field(default_factory=list)

    def highest_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return min(
            (f.severity for f in self.findings),
            key=lambda s: SEVERITY_ORDER[s],
        )
