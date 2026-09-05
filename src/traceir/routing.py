"""Approved detection-to-investigation-profile routing."""
from __future__ import annotations
import dataclasses
from traceir.collectors.base import CollectorCategory
from traceir.detections import DetectionDefinition, DetectionRegistry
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
    detection_rule_id: str | None = None
    detection_attack_context: tuple[str, ...] = ()

    @classmethod
    def from_profile(
        cls,
        profile: InvestigationProfile,
        *,
        detection: DetectionDefinition | None = None,
    ) -> "CollectionPlan":
        allowed = {c.value for c in CollectorCategory}
        values = (set(profile.requested_collectors) | set(profile.required_collectors) |
                  set(profile.optional_collectors) | set(profile.expected_categories))
        unknown = values - allowed
        if unknown: raise ValueError(f"profile requests unsupported collectors: {sorted(unknown)}")
        if not set(profile.required_collectors) <= set(profile.requested_collectors):
            raise ValueError("required collectors must be requested")
        return cls(profile.id, profile.requested_collectors, profile.required_collectors,
                    profile.optional_collectors, profile.before_seconds, profile.after_seconds,
                    profile.expected_categories, profile.attack_context,
                    detection.rule_id if detection else None,
                    detection.attack_context if detection else ())

class DetectionRouter:
    def __init__(
        self,
        profiles: dict[str, InvestigationProfile] | None = None,
        registry: DetectionRegistry | None = None,
    ) -> None:
        self.profiles = profiles or PROFILES
        if registry is not None:
            self.registry = registry
        elif profiles is None:
            self.registry = DetectionRegistry.from_repository(profiles=self.profiles)
        else:
            # A caller-owned profile set must not be forced to accept the
            # repository's detection catalog; it can inject its own registry.
            self.registry = DetectionRegistry()

    def resolve(self, alert: Alert, profile_id: str | None = None,
                allow_generic_fallback: bool = False) -> CollectionPlan:
        detection: DetectionDefinition | None = None
        if profile_id:
            selected = profile_id
            if alert.detection_metadata and alert.detection_metadata.rule_id in self.registry:
                detection = self.registry.get(alert.detection_metadata.rule_id)
        elif alert.detection_metadata and alert.detection_metadata.rule_id:
            detection = self.registry.require(alert.detection_metadata.rule_id)
            selected = detection.investigation_profile
        else:
            selected = alert.detection_metadata.investigation_profile if alert.detection_metadata else None
        if not selected and allow_generic_fallback: selected = "generic-endpoint-investigation"
        if not selected: raise ValueError("no investigation profile resolved from alert or approved fallback")
        if selected not in self.profiles: raise ValueError(f"unknown investigation profile: {selected}")
        return CollectionPlan.from_profile(self.profiles[selected], detection=detection)
