"""
TraceIR: Evidence-First Defensive Incident Response Pipeline.
"""

from traceir.models.alert import Alert, DetectionMetadata
from traceir.models.artifact import Artifact, ArtifactProvenance, CollectorStatus
from traceir.models.incident import CollectorExecutionStatus, IncidentRecord
from traceir.models.manifest import FileHashEntry, IncidentManifest
from traceir.models.timeline import Timeline, TimelineEvent
from traceir.models.normalized import NormalizedEvent
from traceir.pipeline import TraceIRPipeline
from traceir.normalization import EventNormalizer, NormalizedEvidenceSet

__version__ = "0.1.0"

__all__ = [
    "Alert",
    "DetectionMetadata",
    "Artifact",
    "ArtifactProvenance",
    "CollectorStatus",
    "CollectorExecutionStatus",
    "IncidentRecord",
    "FileHashEntry",
    "IncidentManifest",
    "Timeline",
    "TimelineEvent",
    "NormalizedEvent",
    "TraceIRPipeline",
    "EventNormalizer",
    "NormalizedEvidenceSet",
    "__version__",
]
