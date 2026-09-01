"""ULPF — Universal Log Pre-processing Framework.

A high-performance, modular log pre-processing framework for cybersecurity event normalization,
OCSF mapping, lossless raw storage, and transformation lineage tracking.
"""

__version__ = "0.1.0"
__framework_name__ = "ULPF"
__description__ = "Universal Log Pre-processing Framework"

from ulpf.core.exceptions import (
    ULPFError,
    AdapterError,
    InputAdapterError,
    OutputAdapterError,
    DetectionError,
    ParserError,
    MappingError,
    ValidationError,
    StorageError,
    DuckDBStorageError,
    ConfigurationError,
    PipelineError,
)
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
)
from ulpf.core.models.result import (
    ValidationResult,
    StageResult,
    ProcessingResult,
    ProcessingStatus,
)
from ulpf.core.interfaces.input import InputAdapter
from ulpf.core.interfaces.detector import (
    FormatDetector,
    FormatDetectionResult,
    DetectionResult,
)
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.core.interfaces.parser import (
    Parser,
    ParserMetadata,
    ParserSelectionResult,
    ParseResult,
    ParseStatus,
)
from ulpf.parsing.registry import ParserRegistry, get_parser_registry
from ulpf.parsing.drain3.adapter import Drain3ParserAdapter
from ulpf.parsing.native.json_parser import JSONParser
from ulpf.parsing.native.csv_parser import CSVParser
from ulpf.parsing.native.xml_parser import XMLParser
from ulpf.parsing.native.syslog_parser import SyslogParser
from ulpf.parsing.native.cef_parser import CEFParser
from ulpf.parsing.native.leef_parser import LEEFParser
from ulpf.core.interfaces.mapper import Mapper, MappingResult
from ulpf.core.interfaces.validator import Validator
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.semantic.vocabulary import (
    SemanticVocabulary,
    CANONICAL_CONCEPTS,
    DEFAULT_ALIAS_MAP,
)
from ulpf.semantic.normalizers import (
    normalize_ip,
    normalize_port,
    normalize_severity,
    normalize_timestamp,
    normalize_boolean,
    normalize_protocol,
    CANONICAL_SEVERITIES,
)
from ulpf.semantic.engine import SemanticEngine
from ulpf.ocsf.loader import OCSFSchemaLoader
from ulpf.ocsf.registry import OCSFClassRegistry
from ulpf.ocsf.mapper import OCSFMapper
from ulpf.ocsf.validator import OCSFValidator
from ulpf.ossem.models import (
    OssemEventField,
    OssemEventMetadata,
    OssemFieldMetadata,
    OssemEnrichmentSuggestion,
)
from ulpf.ossem.provider import OssemKnowledgeProvider
from ulpf.mapping.models import (
    ApprovalStatus,
    MappingAuditEvent,
    FieldMappingRecord,
    FieldMappingSuggestion,
)
from ulpf.mapping.registry import MappingRegistry, CONCEPT_TO_OCSF_DEFAULT
from ulpf.onboarding.models import (
    OnboardingState,
    OnboardingCandidateField,
    OnboardingSession,
)
from ulpf.onboarding.engine import OnboardingEngine
from ulpf.mapping.ai.models import (
    AIMappingAlternative,
    AIMappingFieldSuggestion,
    AIMappingInput,
    AIMappingResult,
)
from ulpf.mapping.ai.provider import (
    MappingAIProvider,
    MockAIProvider,
    LocalAIProvider,
)
from ulpf.core.pipeline.context import PipelineContext, PipelineResult
from ulpf.core.pipeline.stage import (
    PipelineStage,
    IngestStage,
    FormatDetectStage,
    ParseStage,
    SemanticNormalizationStage,
    MappingStage,
    ValidationStage,
    StorageStage,
    OutputStage,
    LineageStage,
)
from ulpf.core.pipeline.pipeline import Pipeline, ULPFPipeline, BasePipeline
from ulpf.core.config.settings import ULPFSettings, get_settings
from ulpf.storage.duckdb.adapter import DuckDBStorage, DuckDBStorageAdapter
from ulpf.services.doctor import SystemDoctor

__all__ = [
    "__version__",
    "__framework_name__",
    "__description__",
    # Exceptions
    "ULPFError",
    "AdapterError",
    "InputAdapterError",
    "OutputAdapterError",
    "DetectionError",
    "ParserError",
    "MappingError",
    "ValidationError",
    "StorageError",
    "DuckDBStorageError",
    "ConfigurationError",
    "PipelineError",
    # 9 Core Domain Models
    "Source",
    "RawEvent",
    "ParsedEvent",
    "SemanticEvent",
    "NormalizedEvent",
    "TransformationStep",
    "Mapping",
    "MappingRule",
    "ValidationResult",
    "ProcessingResult",
    "StageResult",
    "ProcessingStatus",
    "LineageRecord",
    "RawLogRecord",
    "compute_sha256",
    # Interfaces & Detection
    "InputAdapter",
    "FormatDetector",
    "FormatDetectionResult",
    "DetectionResult",
    "CompositeFormatDetector",
    # Parsing
    "Parser",
    "ParserMetadata",
    "ParserSelectionResult",
    "ParseResult",
    "ParseStatus",
    "ParserRegistry",
    "get_parser_registry",
    "Drain3ParserAdapter",
    "JSONParser",
    "CSVParser",
    "XMLParser",
    "SyslogParser",
    "CEFParser",
    "LEEFParser",
    # Semantic Layer
    "SemanticVocabulary",
    "CANONICAL_CONCEPTS",
    "DEFAULT_ALIAS_MAP",
    "SemanticEngine",
    "SemanticFieldMapping",
    "normalize_ip",
    "normalize_port",
    "normalize_severity",
    "normalize_timestamp",
    "normalize_boolean",
    "normalize_protocol",
    "CANONICAL_SEVERITIES",
    # OCSF Schema Integration
    "OCSFSchemaLoader",
    "OCSFClassRegistry",
    "OCSFMapper",
    "OCSFValidator",
    # OSSEM Knowledge Base Integration
    "OssemEventField",
    "OssemEventMetadata",
    "OssemFieldMetadata",
    "OssemEnrichmentSuggestion",
    "OssemKnowledgeProvider",
    # Mapping Registry
    "ApprovalStatus",
    "MappingAuditEvent",
    "FieldMappingRecord",
    "FieldMappingSuggestion",
    "MappingRegistry",
    "CONCEPT_TO_OCSF_DEFAULT",
    # Onboarding Subsystem
    "OnboardingState",
    "OnboardingCandidateField",
    "OnboardingSession",
    "OnboardingEngine",
    # Optional AI-Assisted Mapping
    "AIMappingAlternative",
    "AIMappingFieldSuggestion",
    "AIMappingInput",
    "AIMappingResult",
    "MappingAIProvider",
    "MockAIProvider",
    "LocalAIProvider",
    "Mapper",
    "MappingResult",
    "Validator",
    "OutputAdapter",
    "StorageAdapter",
    # Pipeline
    "PipelineContext",
    "PipelineResult",
    "Pipeline",
    "ULPFPipeline",
    "BasePipeline",
    "PipelineStage",
    "IngestStage",
    "FormatDetectStage",
    "ParseStage",
    "SemanticNormalizationStage",
    "MappingStage",
    "ValidationStage",
    "StorageStage",
    "OutputStage",
    "LineageStage",
    # Config
    "ULPFSettings",
    "get_settings",
    # Storage
    "DuckDBStorage",
    "DuckDBStorageAdapter",
    # Services
    "SystemDoctor",
]
