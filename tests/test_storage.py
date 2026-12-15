"""Tests for secret redaction, body truncation, and SQLite persistence/purge."""

from __future__ import annotations

from pathlib import Path

from artemis.models import ReportMeta, ScanReport, ScopeInfo
from artemis.storage.db import ArtemisDB
from artemis.storage.redaction import redact_headers, redact_text


def test_redact_headers_and_text() -> None:
    hdrs = redact_headers({"Authorization": "Bearer secret-tok", "Cookie": "sid=123", "Server": "nginx"})
    assert hdrs["Authorization"] == "[REDACTED]"
    assert hdrs["Cookie"] == "[REDACTED]"
    assert hdrs["Server"] == "nginx"

    text = redact_text("Authorization: Bearer abc.def.ghi\napi_key=mysecret123")
    assert "abc.def.ghi" not in text
    assert "mysecret123" not in text
    assert "[REDACTED]" in text

    long_text = redact_text("A" * 200, max_bytes=50)
    assert "TRUNCATED" in long_text


def test_db_save_load_and_purge(tmp_path: Path) -> None:
    db = ArtemisDB(db_path=tmp_path / "artemis.db")
    rep = ScanReport(
        report=ReportMeta(scan_id="ART-OLD-1", generated_utc="2020-01-01T00:00:00Z"),
        scope=ScopeInfo(authorized=["127.0.0.1"]),
    )
    db.save_scan(rep)
    loaded = db.load_scan("ART-OLD-1")
    assert loaded is not None
    assert loaded.report.scan_id == "ART-OLD-1"

    removed = db.purge_scans(older_than_days=30)
    assert removed == 1
    assert db.load_scan("ART-OLD-1") is None
