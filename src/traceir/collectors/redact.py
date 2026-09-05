"""
Privacy-safe data redactor for forensic telemetry.
Sanitizes real IPs, sensitive usernames, and hostnames while preserving
deterministic synthetic values and safe test representations.
"""

from __future__ import annotations

import re
from typing import Any

# Match IPv4 addresses, avoiding known safe loopback / doc subnets
IPV4_PATTERN = re.compile(
    r"\b(?!127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)

# User pattern: DOMAIN\username or DOMAIN/username
USER_PATTERN = re.compile(
    r"(?i)\b([A-Za-z0-9_-]{2,15})[\\/]([A-Za-z0-9._-]{3,30})\b"
)

# Email pattern
EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,7}\b"
)


class PrivacyRedactor:
    """
    Deterministic, privacy-safe redaction engine.
    Ensures that artifacts do not inadvertently leak PII, private domain credentials,
    or internal topology into exported bundles.
    """

    def __init__(
        self,
        enabled: bool = True,
        preserve_tokens: set[str] | None = None,
        synthetic_ip_prefix: str = "198.51.100.",
    ) -> None:
        self.enabled = enabled
        self.preserve_tokens = preserve_tokens or {
            "127.0.0.1",
            "0.0.0.0",
            "localhost",
            "SYNTH_HOST_01",
            "SYNTH_HOST_02",
            "SYSTEM",
            "LOCAL SERVICE",
            "NETWORK SERVICE",
            "Administrator",
            "analyst",
        }
        self.synthetic_ip_prefix = synthetic_ip_prefix
        self._ip_cache: dict[str, str] = {}
        self._counter = 1

    def redact_text(self, text: str) -> str:
        """Sanitize sensitive text patterns."""
        if not self.enabled or not text:
            return text

        # Check if entire text is in preserved tokens
        if text in self.preserve_tokens:
            return text

        def replace_ip(match: re.Match[str]) -> str:
            raw_ip = match.group(0)
            if raw_ip in self.preserve_tokens:
                return raw_ip
            if raw_ip not in self._ip_cache:
                self._ip_cache[raw_ip] = f"{self.synthetic_ip_prefix}{self._counter}"
                self._counter += 1
            return self._ip_cache[raw_ip]

        sanitized = IPV4_PATTERN.sub(replace_ip, text)
        sanitized = USER_PATTERN.sub(r"[REDACTED_DOMAIN\\[REDACTED_USER]]", sanitized)
        sanitized = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", sanitized)
        return sanitized

    def redact(self, data: Any) -> Any:
        """Recursively redact data structures (dict, list, string, primitives)."""
        if not self.enabled:
            return data

        if isinstance(data, str):
            return self.redact_text(data)
        elif isinstance(data, dict):
            return {k: self.redact(v) for k, v in data.items()}
        elif isinstance(data, list):
            return [self.redact(item) for item in data]
        elif isinstance(data, tuple):
            return tuple(self.redact(item) for item in data)
        elif isinstance(data, set):
            return {self.redact(item) for item in data}
        return data
