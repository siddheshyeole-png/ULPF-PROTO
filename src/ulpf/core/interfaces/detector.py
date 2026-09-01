"""Format detector interface for classifying raw log formats."""

from abc import ABC, abstractmethod
from typing import Any
from pydantic import BaseModel, Field, model_validator, ConfigDict
from ulpf.core.models.event import RawEvent, RawLogRecord


class FormatDetectionResult(BaseModel):
    """Result of deterministic format detection on a log sample."""

    model_config = ConfigDict(populate_by_name=True)

    format: str = Field(
        default="unknown",
        description="Detected format name (e.g. json, csv, xml, syslog, cef, leef, plain_text, unknown)",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Detection confidence score between 0.0 and 1.0",
    )
    evidence: list[str] = Field(
        default_factory=list,
        description="List of deterministic heuristic matches, cues, or validations",
    )
    recommended_parser: str = Field(
        default="",
        description="Recommended parser component name for this format",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Additional format metadata (e.g. dialect, rfc, delimiters)",
    )

    @model_validator(mode="before")
    @classmethod
    def _normalize_fields(cls, data: Any) -> Any:
        """Normalize legacy format_name and default recommended_parser."""
        if isinstance(data, dict):
            if "format" not in data and "format_name" in data:
                data["format"] = data["format_name"]
            if not data.get("recommended_parser"):
                fmt = data.get("format", "raw")
                data["recommended_parser"] = f"{fmt}_parser"
        return data

    @property
    def format_name(self) -> str:
        """Compatibility alias for format."""
        return self.format


# Compatibility alias
DetectionResult = FormatDetectionResult


class FormatDetector(ABC):
    """Abstract base class for log format identification."""

    @property
    @abstractmethod
    def detector_name(self) -> str:
        """Name of this format detector."""
        pass

    @abstractmethod
    def detect(self, sample: RawEvent | RawLogRecord | str) -> FormatDetectionResult:
        """Analyze a raw log sample and determine its format.

        Args:
            sample: RawEvent, RawLogRecord, or raw string content to inspect.

        Returns:
            FormatDetectionResult containing format, confidence, evidence, and recommended parser.
        """
        pass
