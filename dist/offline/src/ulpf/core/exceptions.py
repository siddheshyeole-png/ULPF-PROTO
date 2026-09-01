"""Custom exception hierarchy for the ULPF framework."""

from typing import Any


class ULPFError(Exception):
    """Base exception for all ULPF framework errors."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        """Convert exception to dictionary representation."""
        return {
            "error_type": self.__class__.__name__,
            "message": self.message,
            "details": self.details,
        }


class AdapterError(ULPFError):
    """Base error for adapter failures (input/output)."""
    pass


class InputAdapterError(AdapterError):
    """Raised when an input adapter fails to read or connect to log source."""
    pass


class OutputAdapterError(AdapterError):
    """Raised when an output adapter fails to emit logs to target destination."""
    pass


class DetectionError(ULPFError):
    """Raised when log format detection fails or produces ambiguous results."""
    pass


class ParserError(ULPFError):
    """Raised when parsing fails on raw log records."""
    pass


class MappingError(ULPFError):
    """Raised when mapping semantic events to target schemas (e.g. OCSF) fails."""
    pass


class ValidationError(ULPFError):
    """Raised when normalized events fail schema validation."""
    pass


class StorageError(ULPFError):
    """Raised when storage operations fail."""
    pass


class DuckDBStorageError(StorageError):
    """Raised when DuckDB operations, queries, or transactions fail."""
    pass


class ConfigurationError(ULPFError):
    """Raised when configuration validation or loading fails."""
    pass


class PipelineError(ULPFError):
    """Raised when pipeline orchestration encounters unrecoverable errors."""
    pass


class OnboardingError(ULPFError):
    """Raised when source discovery, analysis, or onboarding workflow encounters errors."""
    pass


# Compatibility aliases
ParsingError = ParserError

