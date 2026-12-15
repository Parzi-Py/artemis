"""Tests for LocalAuditLog (encrypted, strictly-local operation log)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from artemis.core.audit import LocalAuditLog


def test_local_audit_log_encrypts_and_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = Fernet.generate_key()
    monkeypatch.setenv("ARTEMIS_AUDIT_KEY", key.decode("utf-8"))

    audit = LocalAuditLog(log_dir=tmp_path / "audit")
    audit.log("info", "nmap_adapter", "Completed service discovery", duration_ms=120)

    raw = audit.log_file.read_bytes()
    assert b"nmap_adapter" not in raw
    assert b"Completed service discovery" not in raw

    cipher = Fernet(key)
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    assert len(lines) == 1
    entry = json.loads(cipher.decrypt(lines[0]))
    assert entry["level"] == "INFO"
    assert entry["module"] == "nmap_adapter"
    assert entry["dur_ms"] == 120


def test_local_audit_log_purge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARTEMIS_AUDIT_KEY", raising=False)
    audit = LocalAuditLog(log_dir=tmp_path / "audit")
    audit.log("warning", "http_rules", "Timeout reached")

    assert audit.purge(max_age_days=30) == 0
    assert audit.purge(max_age_days=0) == 1
    assert audit.log_file.read_bytes().strip() == b""
