"""Lightweight doxxing guard for TraceIR's tracked public content.

This is a portfolio safety check, not a replacement for a secret scanner.
It reports file, line, and rule only; matched values are never printed.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
from pathlib import Path
from collections.abc import Iterable


DEFAULT_PATHS = (
    "README.md",
    "docs",
    "examples/demo-cases",
    "examples/sample-incident",
    "fixtures/demo",
)

RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local Windows path", re.compile(r"(?i)C:\\Users\\")),
    ("local file URI", re.compile(r"(?i)file:///C:/")),
    ("local Unix home path", re.compile(r"(?i)/home/")),
    ("private key header", re.compile(r"-----BEGIN [^-]*(?:PRIVATE|RSA|OPENSSH|EC)[^-]* KEY-----")),
    ("bearer authorization", re.compile(r"(?i)\bAuthorization\s*:\s*Bearer\b")),
    ("credential-like assignment", re.compile(r"(?i)\b(?:password|passwd|token|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+")),
    ("email address", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("known local username", re.compile(r"(?i)\b(?:Dedsec(?!-terminal)|runneradmin)\b")),
    ("known local workstation", re.compile(r"(?i)\bWORKSTATION-SEC-09\b")),
)

SAFE_IPS = {
    "127.0.0.1",
    "0.0.0.0",
}
SAFE_NETWORKS = tuple(ipaddress.ip_network(value) for value in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
IPV4 = re.compile(r"(?<![A-Za-z0-9_])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9_])")


def _tracked_files(root: Path, paths: Iterable[str | Path]) -> list[Path]:
    files: list[Path] = []
    for value in paths:
        path = root / Path(value)
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(item for item in sorted(path.rglob("*")) if item.is_file())
    return sorted(set(files))


def _is_safe_ip(value: str) -> bool:
    if value in SAFE_IPS:
        return True
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return True
    return any(address in network for network in SAFE_NETWORKS)


def scan_files(root: Path | str, paths: Iterable[str | Path] = DEFAULT_PATHS) -> list[str]:
    """Return deterministic, value-free privacy findings for selected files."""
    base = Path(root)
    findings: list[str] = []
    for path in _tracked_files(base, paths):
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(f"{path.relative_to(base).as_posix()}:1: unreadable public file ({type(exc).__name__})")
            continue
        for line_number, line in enumerate(lines, 1):
            for label, pattern in RULES:
                if pattern.search(line):
                    findings.append(f"{path.relative_to(base).as_posix()}:{line_number}: {label}")
            for match in IPV4.finditer(line):
                value = match.group(0)
                if not _is_safe_ip(value):
                    findings.append(f"{path.relative_to(base).as_posix()}:{line_number}: non-approved IPv4 address")
    return sorted(set(findings))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    findings = scan_files(args.root)
    if findings:
        print("TraceIR public privacy check FAILED")
        for finding in findings:
            print(f"  - {finding}")
        return 1
    print("TraceIR public privacy check PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
