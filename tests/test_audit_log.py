"""Tests for LocalAuditLog (encrypted, strictly-local operation log)."""

from __future__ import annotations

from pathlib import Path

from cryptography.fernet import Fernet

from artemis.core.audit import LocalAuditLog


def test_local_audit_log_encrypts_and_reads(tmp_path: Path) -> None:
    key = Fernet.generate_key()
    audit = LocalAuditLog(log_dir=tmp_path / "audit", key=key)
    audit.log("info", "nmap_adapter", "Completed service discovery", duration_ms=120)

    raw = audit.log_file.read_bytes()
    assert b"nmap_adapter" not in raw
    assert b"Completed service discovery" not in raw

    entries = audit.read_entries()
    assert len(entries) == 1
    assert entries[0]["level"] == "INFO"
    assert entries[0]["module"] == "nmap_adapter"
    assert entries[0]["dur_ms"] == 120


def test_local_audit_log_purge(tmp_path: Path) -> None:
    audit = LocalAuditLog(log_dir=tmp_path / "audit")
    audit.log("warning", "http_rules", "Timeout reached")
    assert audit.purge(max_age_days=30) == 0
    assert audit.purge(max_age_days=0) == 1
    assert audit.read_entries() == []
