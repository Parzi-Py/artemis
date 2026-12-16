"""Unified local-credentials AI client for Artemis defensive triage.

Supports Gemini, Claude (Anthropic), and DeepSeek.
API keys are loaded strictly from local environment variables:
  - GEMINI_API_KEY
  - ANTHROPIC_API_KEY
  - DEEPSEEK_API_KEY

Never stores or logs API keys. Never passes API keys in URL query strings.
Redacts sensitive tokens and operator metadata before sending reports to the
selected provider endpoint.
"""

from __future__ import annotations

import copy
import json
import os
from typing import Any, Optional

import httpx
from pydantic import BaseModel, Field

from artemis.storage.redaction import redact_text


class AIAnalysisResult(BaseModel):
    provider: str
    model: str
    content: str
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class AIClient:
    """Minimal unified client for Gemini, Claude, and DeepSeek defensive report triage."""

    _ENV_MAP = {
        "gemini": "GEMINI_API_KEY",
        "claude": "ANTHROPIC_API_KEY",
        "deepseek": "DEEPSEEK_API_KEY",
    }

    _DEFAULT_MODELS = {
        "gemini": "gemini-2.0-flash",
        "claude": "claude-sonnet-4-20250514",
        "deepseek": "deepseek-chat",
    }

    def __init__(
        self,
        provider: str,
        model: Optional[str] = None,
        timeout_sec: float = 120.0,
    ) -> None:
        self.provider = provider.strip().lower()
        if self.provider not in self._ENV_MAP:
            raise ValueError(
                f"Unsupported AI provider: {self.provider!r}. "
                f"Expected one of: {', '.join(self._ENV_MAP)}"
            )
        cleaned_model = (model or "").strip()
        self.model = cleaned_model or self._DEFAULT_MODELS[self.provider]
        if timeout_sec <= 0:
            raise ValueError("timeout_sec must be greater than 0")
        self.timeout_sec = timeout_sec
        self._key = self._load_key()

    def _load_key(self) -> str:
        env_var = self._ENV_MAP[self.provider]
        key = os.environ.get(env_var, "").strip()
        if not key:
            raise RuntimeError(
                f"Environment variable {env_var} is not set. "
                f"Export it in your current terminal session, e.g.:\n"
                f"  export {env_var}='your-api-key'"
            )
        return key

    @staticmethod
    def _sanitize_report(report_data: dict[str, Any], max_report_chars: int) -> str:
        """Strip operator/auth attribution fields and redact credentials before serialization."""
        sanitized = copy.deepcopy(report_data)
        report_meta = sanitized.get("report")
        if isinstance(report_meta, dict):
            report_meta.pop("operator", None)
            report_meta.pop("auth_id", None)

        serialized = json.dumps(sanitized, ensure_ascii=False, indent=2)
        # Apply secret redaction with generous byte bound, then enforce char limit
        redacted = redact_text(serialized, max_bytes=max(max_report_chars * 4, 32_768))
        if len(redacted) > max_report_chars:
            redacted = redacted[:max_report_chars] + "\n... [TRUNCATED]"
        return redacted

    def analyze_report(
        self,
        report_data: dict[str, Any],
        prompt: str,
        *,
        max_report_chars: int = 120_000,
    ) -> AIAnalysisResult:
        """Send sanitized scan report JSON + defensive triage prompt to the provider."""
        if not isinstance(report_data, dict):
            raise ValueError("report_data must be a JSON object (dict).")
        if max_report_chars <= 0:
            raise ValueError("max_report_chars must be greater than 0.")

        serialized = self._sanitize_report(report_data, max_report_chars)
        user_prompt = prompt.strip() or (
            "Perform defensive vulnerability triage on this scan report: "
            "identify likely false positives, prioritize risk, and provide remediation steps."
        )

        full_prompt = (
            f"{user_prompt}\n\n"
            f"=== ARTEMIS SCAN REPORT (JSON) ===\n"
            f"{serialized}\n"
            f"=== END REPORT ===\n\n"
            f"Return a structured defensive triage response with:\n"
            f"1. Confirmed findings vs. likely false positives (considering distro backports and confidence levels)\n"
            f"2. Risk prioritization aligned with SSVC, CISA KEV, EPSS, and CVSS (with CVE/CPE references)\n"
            f"3. Non-destructive manual verification steps\n"
            f"4. Concrete remediation and compensating mitigation guidance\n"
            f"5. Scope, coverage, and NOT_TESTED / VERIFY warnings\n"
        )

        if self.provider == "gemini":
            content, meta = self._call_gemini(full_prompt)
        elif self.provider == "claude":
            content, meta = self._call_claude(full_prompt)
        else:
            content, meta = self._call_deepseek(full_prompt)

        return AIAnalysisResult(
            provider=self.provider,
            model=self.model,
            content=content,
            raw_metadata=meta,
        )

    def _post_json(
        self,
        url: str,
        *,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """Execute HTTPS POST without leaking URLs, headers, or API keys on failure."""
        try:
            with httpx.Client(timeout=self.timeout_sec, verify=True) as client:
                resp = client.post(url, headers=headers, json=payload)
        except httpx.TimeoutException as exc:
            raise RuntimeError(
                f"{self.provider} API request timed out after {self.timeout_sec}s."
            ) from exc
        except httpx.RequestError as exc:
            raise RuntimeError(
                f"{self.provider} API network request failed ({exc.__class__.__name__})."
            ) from exc

        if resp.status_code >= 400:
            detail = ""
            try:
                err_json = resp.json()
                if isinstance(err_json, dict):
                    err_obj = err_json.get("error")
                    if isinstance(err_obj, dict) and err_obj.get("message"):
                        detail = f": {redact_text(str(err_obj['message']), max_bytes=300)}"
                    elif isinstance(err_obj, str):
                        detail = f": {redact_text(err_obj, max_bytes=300)}"
            except ValueError:
                pass
            raise RuntimeError(
                f"{self.provider} API returned HTTP {resp.status_code}{detail}"
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise RuntimeError(f"{self.provider} API returned invalid JSON.") from exc

        if not isinstance(data, dict):
            raise RuntimeError(f"Unexpected {self.provider} response payload type.")
        return data

    def _call_gemini(self, prompt: str) -> tuple[str, dict[str, Any]]:
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent"
        )
        headers = {
            "x-goog-api-key": self._key,
            "content-type": "application/json",
        }
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2},
        }
        data = self._post_json(url, headers=headers, payload=payload)

        candidates = data.get("candidates") or []
        if not candidates:
            feedback = data.get("promptFeedback", {})
            reason = feedback.get("blockReason", "no candidates returned")
            raise RuntimeError(f"Gemini returned an empty response ({reason}).")

        parts = candidates[0].get("content", {}).get("parts") or []
        texts = [str(p["text"]) for p in parts if isinstance(p, dict) and "text" in p]
        if not texts:
            finish_reason = candidates[0].get("finishReason", "unknown")
            raise RuntimeError(
                f"Gemini candidate contained no text parts (finishReason={finish_reason})."
            )
        return "\n".join(texts), {"usage": data.get("usageMetadata", {})}

    def _call_claude(self, prompt: str) -> tuple[str, dict[str, Any]]:
        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": self._key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": self.model,
            "max_tokens": 4096,
            "temperature": 0.2,
            "messages": [{"role": "user", "content": prompt}],
        }
        data = self._post_json(url, headers=headers, payload=payload)

        blocks = data.get("content") or []
        texts = [
            str(b["text"])
            for b in blocks
            if isinstance(b, dict) and b.get("type", "text") == "text" and "text" in b
        ]
        if not texts:
            raise RuntimeError("Unexpected Claude response structure: no text content blocks.")
        return "\n".join(texts), {"usage": data.get("usage", {})}

    def _call_deepseek(self, prompt: str) -> tuple[str, dict[str, Any]]:
        url = "https://api.deepseek.com/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
        }
        data = self._post_json(url, headers=headers, payload=payload)

        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise RuntimeError(f"Unexpected DeepSeek response structure: {exc}") from exc
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError("DeepSeek returned an empty message content.")
        return content, {"usage": data.get("usage", {})}
