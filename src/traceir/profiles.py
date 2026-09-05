"""Alert-driven investigation profiles."""
from __future__ import annotations
import dataclasses
from typing import Any

@dataclasses.dataclass(frozen=True)
class InvestigationProfile:
    id: str
    requested_collectors: tuple[str, ...]
    required_collectors: tuple[str, ...]
    optional_collectors: tuple[str, ...]
    before_seconds: int
    after_seconds: int
    expected_categories: tuple[str, ...]
    attack_context: tuple[str, ...] = ()

    def assess(self, statuses: list[dict[str, Any]]) -> dict[str, Any]:
        by_cat = {str(s["category"]): s for s in statuses}
        category_status = {}
        for category in self.expected_categories:
            item = by_cat.get(category)
            raw_status = item.get("status") if item else "not_requested"
            mapped = {"success": "COMPLETE", "partial": "PARTIAL", "error": "ERROR",
                      "unavailable": "UNAVAILABLE", "not_requested": "NOT_REQUESTED"}.get(raw_status, str(raw_status).upper())
            category_status[category] = {"status": mapped,
                                         "reason": ((item.get("error_message") if item else None) or ("collected" if item else "not requested"))}
        required_failed = [c for c in self.required_collectors if by_cat.get(c, {}).get("status") != "success"]
        optional_failed = [c for c in self.optional_collectors if by_cat.get(c, {}).get("status") != "success"]
        return {"profile_id": self.id,
                "status": "INCOMPLETE" if required_failed else ("PARTIAL" if optional_failed else "COMPLETE"),
                "category_status": category_status, "required_failures": required_failed,
                "optional_gaps": optional_failed, "coverage": f"{sum(v['status'] == 'COMPLETE' for v in category_status.values())}/{len(category_status)}"}

PROFILES = {
    "powershell-investigation": InvestigationProfile("powershell-investigation", ("process_tree", "event_logs", "network_connections", "file_hashes", "user_sessions", "persistence"), ("process_tree", "event_logs"), ("network_connections", "file_hashes", "user_sessions", "persistence"), 600, 300, ("process_tree", "event_logs", "network_connections", "file_hashes", "user_sessions", "persistence"), ("T1059.001",)),
    "suspicious-process-investigation": InvestigationProfile("suspicious-process-investigation", ("process_tree", "event_logs", "network_connections"), ("process_tree",), ("event_logs", "network_connections"), 600, 300, ("process_tree", "event_logs", "network_connections"), ("T1059",)),
    "persistence-investigation": InvestigationProfile("persistence-investigation", ("persistence", "process_tree", "event_logs"), ("persistence",), ("process_tree", "event_logs"), 3600, 300, ("persistence", "process_tree", "event_logs"), ("T1547",)),
    "credential-investigation": InvestigationProfile("credential-investigation", ("event_logs", "user_sessions", "process_tree"), ("event_logs", "user_sessions"), ("process_tree",), 900, 300, ("event_logs", "user_sessions", "process_tree"), ("T1078",)),
    "network-investigation": InvestigationProfile("network-investigation", ("network_connections", "process_tree", "event_logs"), ("network_connections",), ("process_tree", "event_logs"), 600, 600, ("network_connections", "process_tree", "event_logs"), ("T1041",)),
    "generic-endpoint-investigation": InvestigationProfile("generic-endpoint-investigation", ("process_tree", "network_connections", "event_logs", "file_hashes", "persistence", "user_sessions"), ("process_tree",), ("network_connections", "event_logs", "file_hashes", "persistence", "user_sessions"), 600, 300, ("process_tree", "network_connections", "event_logs", "file_hashes", "persistence", "user_sessions")),
    "partial-endpoint-investigation": InvestigationProfile("partial-endpoint-investigation", ("process_tree", "event_logs", "network_connections", "file_hashes", "user_sessions"), ("process_tree", "event_logs", "network_connections"), ("file_hashes", "user_sessions"), 600, 300, ("process_tree", "event_logs", "network_connections", "file_hashes", "persistence", "user_sessions")),
}
