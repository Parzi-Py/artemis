"""Secret redaction and body truncation utilities for untrusted scan artifacts."""

from __future__ import annotations

import re

SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}

_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]+")
_BASIC_RE = re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]+")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api_key|apikey|token|access_token)\s*[:=]\s*['\"]?[^\s'\",;}{]+"
)


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    """Return a copy of HTTP headers with sensitive values replaced by [REDACTED]."""
    return {
        k: ("[REDACTED]" if k.lower() in SENSITIVE_HEADER_NAMES else v)
        for k, v in headers.items()
    }


def redact_text(text: str, *, max_bytes: int = 8192) -> str:
    """Redact common credential patterns and bound artifact size."""
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", text)
    cleaned = _BASIC_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(r"\1=[REDACTED]", cleaned)
    encoded = cleaned.encode("utf-8", errors="replace")
    if len(encoded) > max_bytes:
        truncated = encoded[:max_bytes].decode("utf-8", errors="ignore")
        return f"{truncated}\n...[TRUNCATED {len(encoded) - max_bytes} bytes]"
    return cleaned
