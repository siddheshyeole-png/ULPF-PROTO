"""Domain models package for ULPF framework."""

from ulpf.core.models.source import Source
from ulpf.core.models.event import (
    RawEvent,
    ParsedEvent,
    SemanticEvent,
    NormalizedEvent,
    RawLogRecord,
    compute_sha256,
)
from ulpf.core.models.lineage import (
    TransformationStep,
    LineageRecord,
)
from ulpf.core.models.mapping import (
    Mapping,
    MappingRule,
    SemanticFieldMapping,
)
from ulpf.core.models.result import (
    ValidationResult,
    StageResult,
    ProcessingResult,
    ProcessingStatus,
)

__all__ = [
    # 1. Source
    "Source",
    # 2. RawEvent
    "RawEvent",
    "RawLogRecord",
    "compute_sha256",
    # 3. ParsedEvent
    "ParsedEvent",
    # 4. SemanticEvent
    "SemanticEvent",
    # 5. NormalizedEvent
    "NormalizedEvent",
    # 6. TransformationStep & Lineage
    "TransformationStep",
    "LineageRecord",
    # 7. Mapping & Rules
    "Mapping",
    "MappingRule",
    "SemanticFieldMapping",
    # 8. ValidationResult
    "ValidationResult",
    # 9. ProcessingResult
    "ProcessingResult",
    "StageResult",
    "ProcessingStatus",
]
