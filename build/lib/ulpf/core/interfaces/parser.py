"""Parser interface and metadata models for decomposing raw logs into structured events."""

from abc import ABC, abstractmethod
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent, SemanticEvent


class ParseStatus(str, Enum):
    """Parsing outcome status."""

    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"


class ParserMetadata(BaseModel):
    """Declarative metadata and capabilities for a parser plugin."""

    name: str = Field(..., description="Unique name identifier for this parser plugin")
    version: str = Field(default="1.0.0", description="Semantic version string (e.g. '1.0.0')")
    description: str = Field(default="", description="Human-readable description of parser")
    supported_formats: list[str] = Field(
        default_factory=list,
        description="List of format identifiers supported (e.g. ['json', 'syslog'])",
    )
    capabilities: list[str] = Field(
        default_factory=list,
        description="List of features supported (e.g. ['multiline', 'kv_extraction'])",
    )
    author: str = Field(default="", description="Author or organization name")
    priority: int = Field(
        default=100,
        description="Selection priority (higher numbers take precedence for matching format)",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Custom vendor or plugin configuration"
    )


class ParserSelectionResult(BaseModel):
    """Outcome of parser resolution by the ParserRegistry."""

    selected_parser: Any | None = Field(
        default=None, description="Instantiated parser instance if selected"
    )
    parser_name: str | None = Field(
        default=None, description="Name of selected parser"
    )
    matched_format: str = Field(
        ..., description="Format that triggered parser selection"
    )
    confidence: float = Field(
        default=1.0, ge=0.0, le=1.0, description="Selection confidence score"
    )
    reason: str = Field(
        default="", description="Explanation of why this parser was chosen"
    )

    @property
    def parser(self) -> Any | None:
        """Compatibility alias for selected_parser."""
        return self.selected_parser
    candidates: list[str] = Field(
        default_factory=list, description="Names of all matching candidate parsers considered"
    )


class ParseResult(BaseModel):
    """Result of parsing a raw log record."""

    status: ParseStatus = Field(..., description="Outcome of parsing operation")
    event: Any | None = Field(
        default=None, description="Extracted ParsedEvent or SemanticEvent if successful"
    )
    parsed_id: str | None = Field(
        default=None, description="ID of generated parsed event"
    )
    extracted_fields: dict[str, Any] = Field(
        default_factory=dict, description="Structured key-value pairs extracted from payload"
    )
    unextracted_data: str | None = Field(
        default=None, description="Portion of raw payload that could not be parsed"
    )
    error_message: str | None = Field(
        default=None, description="Detailed error description if parsing failed"
    )
    warnings: list[str] = Field(
        default_factory=list, description="Non-fatal warnings during parsing"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Format or parser metadata"
    )
    diagnostics: dict[str, Any] = Field(
        default_factory=dict, description="Diagnostics such as template id, rules, or version"
    )
    parser_name: str | None = Field(
        default=None, description="Name of parser that processed the log"
    )
    parser_version: str | None = Field(
        default=None, description="Version of parser that processed the log"
    )

    @property
    def raw_fields(self) -> dict[str, Any]:
        """Compatibility alias for extracted_fields."""
        return self.extracted_fields

    @property
    def fields(self) -> dict[str, Any]:
        """Compatibility alias for extracted_fields."""
        return self.extracted_fields


class Parser(ABC):
    """Abstract base class for all log parser plugins."""

    @property
    def metadata(self) -> ParserMetadata:
        """Declarative metadata for this parser."""
        return ParserMetadata(
            name=getattr(self, "parser_name", self.__class__.__name__),
            supported_formats=getattr(self, "supported_formats", []),
        )

    @property
    def parser_name(self) -> str:
        """Unique name of this parser."""
        return self.metadata.name

    @property
    def version(self) -> str:
        """Version of this parser."""
        return self.metadata.version

    @property
    def supported_formats(self) -> list[str]:
        """List of format names this parser can process."""
        return self.metadata.supported_formats

    @property
    def capabilities(self) -> list[str]:
        """List of capabilities supported by this parser."""
        return self.metadata.capabilities

    def can_parse(self, sample: RawEvent | RawLogRecord | str, format_name: str | None = None) -> bool:
        """Check if this parser can handle the provided sample or format.

        Args:
            sample: RawEvent, RawLogRecord, or raw string content.
            format_name: Optional format name hint.

        Returns:
            True if this parser can process the sample, False otherwise.
        """
        if format_name and format_name in self.supported_formats:
            return True
        return False

    @abstractmethod
    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        """Parse a raw log record into a structured event.

        Args:
            record: RawEvent, RawLogRecord, or raw string content to parse.

        Returns:
            ParseResult containing the parsed event or failure details.
        """
        pass
