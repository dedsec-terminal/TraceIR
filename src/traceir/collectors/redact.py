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

# User pattern: DOMAIN\username or DOMAIN/username. Keeping the domain prefix
# uppercase avoids treating ordinary Windows paths such as C:\Windows\System32
# as account names.
USER_PATTERN = re.compile(
    r"\b([A-Z][A-Z0-9_-]{1,15})[\\/]([A-Za-z0-9._-]{3,30})\b"
)

WINDOWS_USER_PATH_PATTERN = re.compile(r"(?i)([A-Za-z]:\\Users\\)([^\\/:]+)(?=\\|$)")
UNIX_USER_PATH_PATTERN = re.compile(r"(?i)(/home/)([^/]+)(?=/|$)")
SECRET_PATTERN = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\s*[:=]\s*([^\s,;]+)"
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
        self._user_cache: dict[str, str] = {}
        self._host_cache: dict[str, str] = {}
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

        sanitized = SECRET_PATTERN.sub(lambda match: f"{match.group(1)}=[REDACTED_SECRET]", text)
        # Redact the account component while preserving Windows path structure.
        sanitized = WINDOWS_USER_PATH_PATTERN.sub(r"\1[USER]", sanitized)
        sanitized = UNIX_USER_PATH_PATTERN.sub(r"\1[USER]", sanitized)
        sanitized = IPV4_PATTERN.sub(replace_ip, sanitized)
        sanitized = USER_PATTERN.sub(r"[REDACTED_DOMAIN\\[REDACTED_USER]]", sanitized)
        sanitized = EMAIL_PATTERN.sub("[REDACTED_EMAIL]", sanitized)
        return sanitized

    def redact_host(self, host: str) -> str:
        """Return a stable non-identifying host label for case metadata."""
        if not self.enabled or host in self.preserve_tokens or host.startswith("SYNTH_"):
            return host
        if host not in self._host_cache:
            self._host_cache[host] = f"[HOST_{len(self._host_cache) + 1}]"
        return self._host_cache[host]

    def redact_user(self, user: str) -> str:
        """Return a stable non-identifying account label for structured fields."""
        if not self.enabled or user in self.preserve_tokens:
            return user
        if user not in self._user_cache:
            self._user_cache[user] = f"[USER_{len(self._user_cache) + 1}]"
        return self._user_cache[user]

    def redact(self, data: Any) -> Any:
        """Recursively redact data structures (dict, list, string, primitives)."""
        if not self.enabled:
            return data

        if isinstance(data, str):
            return self.redact_text(data)
        elif isinstance(data, dict):
            redacted: dict[Any, Any] = {}
            for key, value in data.items():
                key_text = str(key).casefold()
                if any(token in key_text for token in ("password", "passwd", "secret", "token", "api_key", "access_token", "authorization")):
                    redacted[key] = "[REDACTED_SECRET]"
                elif key_text in {"host", "host_id", "hostname", "computer_name", "computer", "client_name", "source_host", "destination_host"} and isinstance(value, str):
                    redacted[key] = self.redact_host(value)
                elif key_text in {"user", "username", "actor", "account", "targetusername", "target_user_name"} and isinstance(value, str):
                    redacted[key] = self.redact_user(value)
                else:
                    redacted[key] = self.redact(value)
            return redacted
        elif isinstance(data, list):
            return [self.redact(item) for item in data]
        elif isinstance(data, tuple):
            return tuple(self.redact(item) for item in data)
        elif isinstance(data, set):
            return {self.redact(item) for item in data}
        return data
