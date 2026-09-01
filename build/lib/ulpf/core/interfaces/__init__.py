"""Core abstract interfaces for ULPF framework."""

from ulpf.core.interfaces.input import InputAdapter
from ulpf.core.interfaces.detector import FormatDetector, DetectionResult
from ulpf.core.interfaces.parser import Parser, ParseResult, ParseStatus
from ulpf.core.interfaces.mapper import Mapper, MappingResult
from ulpf.core.interfaces.validator import Validator, ValidationResult
from ulpf.core.interfaces.output import OutputAdapter
from ulpf.core.interfaces.storage import StorageAdapter

__all__ = [
    "InputAdapter",
    "FormatDetector",
    "DetectionResult",
    "Parser",
    "ParseResult",
    "ParseStatus",
    "Mapper",
    "MappingResult",
    "Validator",
    "ValidationResult",
    "OutputAdapter",
    "StorageAdapter",
]
