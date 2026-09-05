"""Safe metadata-only detection registry for approved repository rules.

TraceIR uses detection files to select an approved investigation profile. It
does not evaluate Sigma conditions and never treats a detection file as code.
"""

from __future__ import annotations

import dataclasses
import re
from pathlib import Path
from typing import Any, Iterable

import yaml

from traceir.models.alert import DetectionMetadata
from traceir.profiles import InvestigationProfile, PROFILES


_RULE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$")
_ATTACK_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_ALLOWED_KEYS = {
    "id", "rule_id", "title", "rule_title", "status", "level", "description",
    "author", "date", "references", "tags", "logsource", "detection",
    "falsepositives", "investigation_profile", "attack_context",
}


@dataclasses.dataclass(frozen=True)
class DetectionDefinition:
    """Approved metadata required for routing and analyst context."""

    rule_id: str
    title: str
    investigation_profile: str
    attack_context: tuple[str, ...] = ()
    status: str = "experimental"
    level: str = "medium"
    description: str = ""
    author: str = ""
    date: str = ""
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    logsource: dict[str, Any] = dataclasses.field(default_factory=dict)
    detection: dict[str, Any] = dataclasses.field(default_factory=dict)
    falsepositives: tuple[str, ...] = ()

    @classmethod
    def from_mapping(
        cls,
        data: dict[str, Any],
        *,
        profiles: dict[str, InvestigationProfile],
        source: str,
    ) -> "DetectionDefinition":
        if not isinstance(data, dict):
            raise ValueError(f"detection definition {source} must be a mapping")
        forbidden = sorted(set(data) - _ALLOWED_KEYS)
        if forbidden:
            raise ValueError(f"detection definition {source} contains unsupported keys: {forbidden}")
        if "collectors" in data or "collector" in data or "collection_plan" in data:
            raise ValueError(f"detection definition {source} cannot define collectors")

        rule_id = str(data.get("rule_id") or data.get("id") or "").strip()
        if not _RULE_ID.fullmatch(rule_id):
            raise ValueError(f"detection definition {source} has an invalid rule_id")
        title = str(data.get("title") or data.get("rule_title") or "").strip()
        if not title:
            raise ValueError(f"detection definition {source} is missing title")
        profile_id = str(data.get("investigation_profile") or "").strip()
        if profile_id not in profiles:
            raise ValueError(f"detection definition {source} references unknown profile: {profile_id}")

        tags = _string_tuple(data.get("tags", ()), f"{source}.tags")
        explicit_context = _string_tuple(data.get("attack_context", ()), f"{source}.attack_context")
        attack_context = explicit_context or tuple(
            match.group(1).upper() for tag in tags if (match := _ATTACK_TAG.fullmatch(tag))
        )
        return cls(
            rule_id=rule_id,
            title=title,
            investigation_profile=profile_id,
            attack_context=attack_context,
            status=str(data.get("status", "experimental")),
            level=str(data.get("level", "medium")),
            description=str(data.get("description", "")),
            author=str(data.get("author", "")),
            date=str(data.get("date", "")),
            references=_string_tuple(data.get("references", ()), f"{source}.references"),
            tags=tags,
            logsource=_mapping(data.get("logsource", {}), f"{source}.logsource"),
            detection=_mapping(data.get("detection", {}), f"{source}.detection"),
            falsepositives=_string_tuple(data.get("falsepositives", ()), f"{source}.falsepositives"),
        )

    def to_metadata(self) -> DetectionMetadata:
        return DetectionMetadata(
            rule_id=self.rule_id,
            rule_title=self.title,
            status=self.status,
            level=self.level,
            description=self.description,
            author=self.author,
            date=self.date,
            references=list(self.references),
            tags=list(self.tags),
            logsource=dict(self.logsource),
            detection=dict(self.detection),
            falsepositives=list(self.falsepositives),
            investigation_profile=self.investigation_profile,
        )


def _string_tuple(value: Any, label: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{label} must be a list of strings")
    if not all(isinstance(item, str) for item in value):
        raise ValueError(f"{label} must be a list of strings")
    return tuple(str(item) for item in value)


def _mapping(value: Any, label: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a mapping")
    return dict(value)


class DetectionRegistry:
    """Registry of repository-owned, metadata-only detection definitions."""

    def __init__(self, definitions: Iterable[DetectionDefinition] = ()) -> None:
        self._definitions: dict[str, DetectionDefinition] = {}
        for definition in definitions:
            if definition.rule_id in self._definitions:
                raise ValueError(f"duplicate detection rule_id: {definition.rule_id}")
            self._definitions[definition.rule_id] = definition

    @classmethod
    def from_directory(
        cls,
        directory: Path | str,
        *,
        profiles: dict[str, InvestigationProfile] | None = None,
    ) -> "DetectionRegistry":
        root = Path(directory)
        if not root.is_dir():
            raise ValueError(f"detection directory not found: {root}")
        approved_profiles = profiles or PROFILES
        definitions: list[DetectionDefinition] = []
        paths = sorted((*root.glob("*.yml"), *root.glob("*.yaml")))
        for path in paths:
            try:
                loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            except (OSError, yaml.YAMLError) as exc:
                raise ValueError(f"unable to load detection definition {path.name}: {exc}") from exc
            definitions.append(DetectionDefinition.from_mapping(
                loaded, profiles=approved_profiles, source=path.name,
            ))
        return cls(definitions)

    @classmethod
    def from_repository(
        cls,
        *,
        profiles: dict[str, InvestigationProfile] | None = None,
    ) -> "DetectionRegistry":
        root = Path(__file__).resolve().parents[2] / "detections" / "sigma"
        return cls.from_directory(root, profiles=profiles)

    def get(self, rule_id: str) -> DetectionDefinition | None:
        return self._definitions.get(rule_id)

    def require(self, rule_id: str) -> DetectionDefinition:
        definition = self.get(rule_id)
        if definition is None:
            raise ValueError(f"unknown detection rule_id: {rule_id}")
        return definition

    def __contains__(self, rule_id: str) -> bool:
        return rule_id in self._definitions

    def __len__(self) -> int:
        return len(self._definitions)
