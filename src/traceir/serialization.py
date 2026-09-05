"""
Canonical serialization, hashing, and timestamp normalization for TraceIR.
Ensures deterministic cryptographic integrity and UTC-standardized timestamps.
"""

from __future__ import annotations

import dataclasses
import datetime
import enum
import hashlib
import json
import re
from typing import Any


def normalize_utc_timestamp(val: str | datetime.datetime | int | float | None) -> str:
    """
    Normalize any supported timestamp representation into a canonical UTC ISO 8601 string.
    Always terminates in 'Z'.
    """
    if val is None:
        raise ValueError("timestamp is required; use current_utc_timestamp for collection time")
    elif isinstance(val, (int, float)):
        # If timestamp is in milliseconds (> 100 billion)
        if val > 1e11:
            val = val / 1000.0
        dt = datetime.datetime.fromtimestamp(val, tz=datetime.timezone.utc)
    elif isinstance(val, datetime.datetime):
        if val.tzinfo is None:
            dt = val.replace(tzinfo=datetime.timezone.utc)
        else:
            dt = val.astimezone(datetime.timezone.utc)
    elif isinstance(val, str):
        cleaned = val.strip()
        if not cleaned:
            raise ValueError("timestamp is empty")
        else:
            if cleaned.endswith('Z') or cleaned.endswith('z'):
                cleaned = cleaned[:-1] + '+00:00'
            try:
                parsed = datetime.datetime.fromisoformat(cleaned)
                if parsed.tzinfo is None:
                    dt = parsed.replace(tzinfo=datetime.timezone.utc)
                else:
                    dt = parsed.astimezone(datetime.timezone.utc)
            except ValueError:
                patterns = [
                    '%Y-%m-%d %H:%M:%S',
                    '%Y-%m-%d %H:%M:%S.%f',
                    '%Y/%m/%d %H:%M:%S',
                    '%d-%m-%Y %H:%M:%S',
                ]
                dt = None
                for p in patterns:
                    try:
                        parsed = datetime.datetime.strptime(cleaned, p)
                        dt = parsed.replace(tzinfo=datetime.timezone.utc)
                        break
                    except ValueError:
                        continue
                if dt is None:
                    raise ValueError(f"Unable to parse timestamp string: {val}")
    else:
        raise TypeError(f"Unsupported timestamp type: {type(val)}")

    if dt.microsecond != 0:
        return dt.strftime('%Y-%m-%dT%H:%M:%S.%fZ')
    return dt.strftime('%Y-%m-%dT%H:%M:%SZ')


def normalize_event_timestamp(val: str | datetime.datetime | int | float | None) -> tuple[str | None, str]:
    """Normalize an event timestamp without fabricating chronology."""
    if val is None or (isinstance(val, str) and not val.strip()):
        return None, "unavailable"
    try:
        result = normalize_utc_timestamp(val)
    except (TypeError, ValueError, OverflowError):
        return None, "invalid"
    if isinstance(val, datetime.datetime):
        return result, "assumed_timezone" if val.tzinfo is None else "observed"
    if isinstance(val, str):
        cleaned = val.strip()
        has_explicit_zone = cleaned.endswith(("Z", "z")) or bool(re.search(r"[+-]\d{2}:?\d{2}$", cleaned))
        return result, "observed" if has_explicit_zone else "assumed_timezone"
    return result, "normalized"


def current_utc_timestamp() -> str:
    """Return current system time formatted as canonical UTC ISO string."""
    return normalize_utc_timestamp(datetime.datetime.now(datetime.timezone.utc))


def compute_sha256(data: str | bytes) -> str:
    """Compute SHA-256 digest in lowercase hexadecimal format."""
    if isinstance(data, str):
        b = data.encode('utf-8')
    else:
        b = data
    return hashlib.sha256(b).hexdigest()


class _CanonicalJsonEncoder(json.JSONEncoder):
    """JSON encoder handling dataclasses, enums, dates, and sets with strict reproducibility."""

    def default(self, o: Any) -> Any:
        if dataclasses.is_dataclass(o):
            return dataclasses.asdict(o)
        if isinstance(o, enum.Enum):
            return o.value
        if isinstance(o, (datetime.datetime, datetime.date)):
            return normalize_utc_timestamp(o)
        if isinstance(o, (set, frozenset)):
            return sorted(list(o))
        if isinstance(o, bytes):
            return o.hex()
        return super().default(o)


def to_canonical_json(obj: Any, indent: int = 2) -> str:
    """
    Serialize object to canonical JSON with sorted keys, consistent indent,
    and a single trailing newline.
    """
    return json.dumps(
        obj,
        cls=_CanonicalJsonEncoder,
        sort_keys=True,
        indent=indent,
        ensure_ascii=False,
    ) + "\n"


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize object to UTF-8 encoded canonical JSON bytes."""
    return to_canonical_json(obj).encode('utf-8')
