"""Approved detection-to-investigation-profile routing."""
from __future__ import annotations
import dataclasses
from traceir.collectors.base import CollectorCategory
from traceir.models.alert import Alert
from traceir.profiles import InvestigationProfile, PROFILES

@dataclasses.dataclass(frozen=True)
class CollectionPlan:
    profile_id: str
    requested_collectors: tuple[str, ...]
    required_collectors: tuple[str, ...]
    optional_collectors: tuple[str, ...]
    before_seconds: int
    after_seconds: int
    expected_categories: tuple[str, ...]
    attack_context: tuple[str, ...]

    @classmethod
    def from_profile(cls, profile: InvestigationProfile) -> "CollectionPlan":
        allowed = {c.value for c in CollectorCategory}
        values = (set(profile.requested_collectors) | set(profile.required_collectors) |
                  set(profile.optional_collectors) | set(profile.expected_categories))
        unknown = values - allowed
        if unknown: raise ValueError(f"profile requests unsupported collectors: {sorted(unknown)}")
        if not set(profile.required_collectors) <= set(profile.requested_collectors):
            raise ValueError("required collectors must be requested")
        return cls(profile.id, profile.requested_collectors, profile.required_collectors,
                    profile.optional_collectors, profile.before_seconds, profile.after_seconds,
                    profile.expected_categories, profile.attack_context)

class DetectionRouter:
    def __init__(self, profiles: dict[str, InvestigationProfile] | None = None) -> None:
        self.profiles = profiles or PROFILES

    def resolve(self, alert: Alert, profile_id: str | None = None,
                allow_generic_fallback: bool = False) -> CollectionPlan:
        selected = profile_id or (alert.detection_metadata.investigation_profile if alert.detection_metadata else None)
        if not selected and allow_generic_fallback: selected = "generic-endpoint-investigation"
        if not selected: raise ValueError("no investigation profile resolved from alert or approved fallback")
        if selected not in self.profiles: raise ValueError(f"unknown investigation profile: {selected}")
        return CollectionPlan.from_profile(self.profiles[selected])
