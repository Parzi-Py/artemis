"""Unit tests for AIClient defensive triage and AdvisoryCorrelatorPlugin."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from artemis.core.ai_client import AIClient
from artemis.models import (
    Asset,
    Confidence,
    Finding,
    FindingStatus,
    SSVCAction,
    Severity,
)
from artemis.network_gate import NetworkGate, ScopeGuard, load_profile
from artemis.plugin_manager import PluginManager
from artemis.plugins.base import ScanContext
from artemis.plugins.exploit_adapter import AdvisoryCorrelatorPlugin
from artemis.storage.db import ArtemisDB


def test_ai_client_requires_env_key_and_valid_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="Unsupported AI provider"):
        AIClient(provider="unknown")

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY is not set"):
        AIClient(provider="gemini")


def test_ai_client_sanitizes_report_and_uses_header_for_gemini(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_key = "AIzaSy-SUPER-SECRET-TEST-KEY"
    monkeypatch.setenv("GEMINI_API_KEY", secret_key)
    captured: dict[str, Any] = {}

    def _fake_post(
        self_client: httpx.Client,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> httpx.Response:
        captured["url"] = url
        captured["headers"] = headers or {}
        captured["params"] = kwargs.get("params")
        captured["payload"] = json or {}
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": "Defensive triage summary"}]}}],
                "usageMetadata": {"totalTokenCount": 42},
            },
        )

    monkeypatch.setattr(httpx.Client, "post", _fake_post)

    client = AIClient(provider="gemini")
    raw_report = {
        "report": {
            "scan_id": "ART-TEST-1",
            "operator": "jdoe",
            "auth_id": "AUTH-999",
        },
        "findings": [
            {
                "id": "F-1",
                "evidence": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret",
            }
        ],
    }
    res = client.analyze_report(raw_report, "Prioritize remediation")

    assert res.provider == "gemini"
    assert res.content == "Defensive triage summary"
    # Key must NEVER be placed in URL or query params
    assert secret_key not in captured["url"]
    assert captured["params"] is None
    assert captured["headers"]["x-goog-api-key"] == secret_key

    sent_text = captured["payload"]["contents"][0]["parts"][0]["text"]
    assert "jdoe" not in sent_text
    assert "AUTH-999" not in sent_text
    assert "eyJhbGciOiJIUzI1NiJ9.secret" not in sent_text
    assert "[REDACTED]" in sent_text


def test_ai_client_http_error_does_not_leak_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_key = "sk-ant-SECRET-KEY-9999"
    monkeypatch.setenv("ANTHROPIC_API_KEY", secret_key)

    def _fake_error_post(self_client: httpx.Client, url: str, **kwargs: Any) -> httpx.Response:
        return httpx.Response(401, json={"error": {"message": "invalid x-api-key"}})

    monkeypatch.setattr(httpx.Client, "post", _fake_error_post)

    client = AIClient(provider="claude")
    with pytest.raises(RuntimeError) as exc_info:
        client.analyze_report({"report": {"scan_id": "ART-1"}}, "Triage")

    assert "HTTP 401" in str(exc_info.value)
    assert secret_key not in str(exc_info.value)


def test_advisory_correlator_registered_in_plugin_manager(tmp_path: Path) -> None:
    pm = PluginManager(config_dir=tmp_path)
    names = {r.plugin.name for r in pm.discover()}
    assert "advisory-correlator" in names


@pytest.mark.asyncio
async def test_advisory_correlator_matches_kev_and_offline_advisories(tmp_path: Path) -> None:
    db_path = tmp_path / "artemis.db"
    db = ArtemisDB(db_path=db_path)
    with db._connect() as conn:
        conn.execute(
            """
            INSERT INTO kev_entries (cve_id, vendor, product, due_date, short_description)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("CVE-2021-41773", "Apache", "HTTP Server", "2021-11-01", "Apache 2.4.49 path traversal"),
        )
        conn.execute(
            """
            INSERT INTO epss_scores (cve_id, epss, percentile)
            VALUES (?, ?, ?)
            """,
            ("CVE-2021-41773", 0.974, 0.999),
        )

    adv_dir = tmp_path / "advisories"
    adv_dir.mkdir(parents=True)
    (adv_dir / "internal.json").write_text(
        json.dumps(
            [
                {
                    "cve": "CVE-2024-9999",
                    "title": "Internal Advisory 2024-9999",
                    "advisory_url": "https://security.example.org/advisories/2024-9999",
                    "remediation": "Upgrade internal-gateway to 2.1.4.",
                }
            ]
        ),
        encoding="utf-8",
    )

    gate = NetworkGate(scope=ScopeGuard(authorized=["10.0.0.10"]), profile=load_profile("standard"))
    prior_findings = [
        Finding(
            id="NUC-1",
            title="Apache 2.4.49 detected",
            severity=Severity.HIGH,
            status=FindingStatus.CONFIRMED,
            confidence=Confidence.HIGH,
            source_plugin="nuclei",
            evidence_type="Template",
            asset="web01.local",
            location="https://web01.local:443",
            cve=["CVE-2021-41773", "CVE-2024-9999"],
            description="Detected by template",
            evidence="Banner match",
            remediation="Upgrade Apache",
        )
    ]
    ctx = ScanContext(
        targets=["10.0.0.10"],
        gate=gate,
        config_dir=tmp_path,
        db_path=db_path,
        discovered_assets=[Asset(id="a1", name="web01.local", address="10.0.0.10")],
        findings=prior_findings,
    )

    plugin = AdvisoryCorrelatorPlugin()
    res = await plugin.run(ctx)

    assert len(res.findings) == 2
    by_cve = {f.cve[0]: f for f in res.findings}

    kev_f = by_cve["CVE-2021-41773"]
    assert kev_f.severity == Severity.CRITICAL
    assert kev_f.ssvc_action == SSVCAction.ACT
    assert kev_f.kev is not None and kev_f.kev.due == "2021-11-01"
    assert kev_f.epss == pytest.approx(0.974)
    assert all(ref.startswith("https://") for ref in kev_f.references)

    adv_f = by_cve["CVE-2024-9999"]
    assert adv_f.severity == Severity.HIGH
    assert adv_f.ssvc_action == SSVCAction.ATTEND
    assert "Upgrade internal-gateway to 2.1.4." in adv_f.remediation
    assert "https://security.example.org/advisories/2024-9999" in adv_f.references
    assert len(res.soc_entries) == 2
