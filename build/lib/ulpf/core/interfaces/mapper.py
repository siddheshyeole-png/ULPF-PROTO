"""Mapper interface for translating semantic events to target schemas (OCSF)."""

from abc import ABC, abstractmethod
from typing import Any
from pydantic import BaseModel, Field
from ulpf.core.models.event import SemanticEvent, NormalizedEvent


class MappingResult(BaseModel):
    """Result of mapping a semantic event to a target schema."""

    success: bool = Field(..., description="Whether mapping completed successfully")
    event: NormalizedEvent | None = Field(
        default=None, description="Mapped normalized event if successful"
    )
    confidence: float = Field(
        default=1.0, ge=0.0, le=1.0, description="Mapping confidence score (0.0 - 1.0)"
    )
    confidence_score: float = Field(
        default=1.0, ge=0.0, le=1.0, description="Alias for confidence score"
    )
    target_schema: str = Field(
        default="ocsf", description="Target schema name (e.g. 'ocsf')"
    )
    target_version: str = Field(
        default="1.1.0", description="Target schema version"
    )
    applied_rules: list[Any] = Field(
        default_factory=list, description="Mapping rules applied during transformation"
    )
    unmapped_fields: list[str] = Field(
        default_factory=list, description="Fields from semantic event that could not be mapped"
    )
    warnings: list[str] = Field(
        default_factory=list, description="Mapping warnings or deprecations"
    )
    duration_ms: float = Field(
        default=0.0, description="Mapping execution time in milliseconds"
    )


class Mapper(ABC):
    """Abstract base class for event schema mappers."""

    @property
    @abstractmethod
    def mapper_name(self) -> str:
        """Name of this mapper."""
        pass

    @property
    @abstractmethod
    def target_schema(self) -> str:
        """Target schema name (e.g. 'ocsf')."""
        pass

    @property
    @abstractmethod
    def target_schema_version(self) -> str:
        """Target schema version (e.g. '1.1.0')."""
        pass

    @abstractmethod
    def map(self, semantic_event: SemanticEvent) -> MappingResult:
        """Map a SemanticEvent to a NormalizedEvent in the target schema.

        Args:
            semantic_event: Canonical semantic event

        Returns:
            MappingResult containing the NormalizedEvent and mapping metrics.
        """
        pass
