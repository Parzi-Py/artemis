"""Local encrypted audit log for Artemis.

Strictly local. Never emitted to network. No operator identity,
no authorization ID, no target information. Only for debugging
and post-incident analysis of tool behavior.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet


class LocalAuditLog:
    """Encrypted, strictly-local operation log.

    Storage: 0700 dir, 0600 file, Fernet-encrypted lines.
    Content: timestamp, level, module name, message (no target/operator).
    """

    def __init__(self, log_dir: Optional[Path] = None, key: Optional[bytes] = None) -> None:
        self.log_dir = log_dir or Path.home() / ".local" / "share" / "artemis" / "audit"
        self.log_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            os.chmod(self.log_dir, 0o700)
        except OSError:
            pass
        self._key = key if key is not None else self._load_or_create_key()
        self._cipher = Fernet(self._key)
        self.log_file = self.log_dir / "artemis.audit.enc"
        if not self.log_file.exists():
            self.log_file.touch(mode=0o600)
            try:
                os.chmod(self.log_file, 0o600)
            except OSError:
                pass

    def _load_or_create_key(self) -> bytes:
        """Key from env var or local key file (0600). Never in config YAML."""
        env_key = os.environ.get("ARTEMIS_AUDIT_KEY")
        if env_key:
            return env_key.encode("utf-8")
        key_file = self.log_dir / "audit.key"
        if key_file.exists():
            return key_file.read_bytes().strip()
        key = Fernet.generate_key()
        key_file.write_bytes(key)
        try:
            key_file.chmod(0o600)
        except OSError:
            pass
        return key

    def log(
        self,
        level: str,
        module: str,
        message: str,
        duration_ms: int = 0,
    ) -> None:
        """Append one encrypted entry (no target IP/domain, no operator, no findings)."""
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": level.upper(),
            "module": module,
            "msg": message,
            "dur_ms": duration_ms,
        }
        encrypted = self._cipher.encrypt(json.dumps(entry).encode("utf-8"))
        with open(self.log_file, "ab") as f:
            f.write(encrypted + b"\n")

    def read_entries(self) -> list[dict]:
        """Decrypt and return stored operation entries."""
        if not self.log_file.exists():
            return []
        entries: list[dict] = []
        with open(self.log_file, "rb") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(self._cipher.decrypt(line)))
                except Exception:
                    continue
        return entries

    def purge(self, max_age_days: int = 30) -> int:
        """Remove entries older than max_age_days. Returns count removed."""
        if not self.log_file.exists():
            return 0
        cutoff = datetime.now(timezone.utc).timestamp() - (max_age_days * 86400)
        kept: list[bytes] = []
        removed = 0
        with open(self.log_file, "rb") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(self._cipher.decrypt(line))
                    ts = datetime.fromisoformat(data["ts"]).timestamp()
                    if ts >= cutoff:
                        kept.append(line)
                    else:
                        removed += 1
                except Exception:
                    kept.append(line)
        with open(self.log_file, "wb") as f:
            for line in kept:
                f.write(line + b"\n")
        return removed
